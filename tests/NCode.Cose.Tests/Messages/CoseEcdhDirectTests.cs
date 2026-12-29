// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

/// <summary>
/// Proves the direct ECDH-ES + HKDF recipients of RFC 9053 §6.3.1 on <c>COSE_Encrypt</c>, and that a <c>COSE_Mac</c>
/// takes none (ADR-1735).
/// </summary>
public sealed class CoseEcdhDirectTests
{
    // The cose-wg key X25519-bob as PKCS #8 (RFC 8410); a sender may encrypt to the private key too.
    private const string X25519Pkcs8 =
        "302E020100300506032B656E0422042058AB087E624A8A4B79E17F8B83800EE66F3BB1292618B6FD1C2F8B27FF88E06B";
    private const string P256Key =
        "A401022001215820" + CoseTestKeys.EcP256X + "225820" + CoseTestKeys.EcP256Y;
    private const string PartyU = "A1A2A3A4A5A6A7A8A9AAABACADAEAFB0";

    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    private static (SecretKey Private, SecretKey Public) CreateKeys(CoseTestHost host, string curve)
    {
        var metadata = new KeyMetadata { KeyId = "recipient" };
        if (curve == "X25519")
        {
            Assert.True(host.SecretKeyTypes.TryGet("okp", out var okp));
            var key = okp.DeserializeKeyMaterial(
                metadata,
                SecretEncodings.Pkcs8,
                CoseTestKeys.Hex(X25519Pkcs8)
            );
            return (key, key);
        }

        var ecdsa = ECDsa.Create(
            curve == "P-256" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP521
        );
        var publicKey = ECDsa.Create(ecdsa.ExportParameters(includePrivateParameters: false));
        return (
            host.KeyFactory.CreateEcc(metadata, ecdsa),
            host.KeyFactory.CreateEccPublicKey(metadata, publicKey)
        );
    }

    private static CoseRecipients Recipients(
        CoseAlgorithm content,
        SecretKey key,
        Dictionary<CoseLabel, CoseValue>? headers = null,
        CoseAlgorithm? algorithm = null
    ) =>
        new(
            content,
            [
                new CoseRecipient(new(key, algorithm ?? CoseAlgorithms.EcdhEsHkdf256))
                {
                    UnprotectedHeaders = headers ?? [],
                },
            ]
        );

    private static CoseDecryptionParameters DecryptionParameters(params SecretKey[] keys) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm, CoseAlgorithmIdentifiers.A256Gcm],
            ValidKeyDistributionAlgorithms =
            [
                CoseAlgorithmIdentifiers.EcdhEsHkdf256,
                CoseAlgorithmIdentifiers.EcdhEsHkdf512,
            ],
            Keys = keys,
        };

    #region EncodeEncrypt Tests

    [Theory]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsHkdf256, "P-256", CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsHkdf512, "P-256", CoseAlgorithmIdentifiers.A256Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsHkdf256, "P-521", CoseAlgorithmIdentifiers.A256Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsHkdf512, "P-521", CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsHkdf256, "X25519", CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsHkdf512, "X25519", CoseAlgorithmIdentifiers.A256Gcm)]
    public async Task EncodeEncrypt_EcdhEsRecipient_RoundTrips(
        int algorithm,
        string curve,
        int contentAlgorithm
    )
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, curve);
        var content =
            contentAlgorithm == CoseAlgorithmIdentifiers.A128Gcm
                ? CoseAlgorithms.A128Gcm
                : CoseAlgorithms.A256Gcm;
        var ecdh =
            algorithm == CoseAlgorithmIdentifiers.EcdhEsHkdf256
                ? CoseAlgorithms.EcdhEsHkdf256
                : CoseAlgorithms.EcdhEsHkdf512;

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            Recipients(content, publicKey, algorithm: ecdh),
            new CoseEncodingParameters()
        );

        // One recipient: alg in its protected bucket, an ephemeral key and a kid, and no ciphertext.
        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        Assert.Contains($"818344A10138{-1 - algorithm:X2}A2", hex, StringComparison.Ordinal);
        Assert.EndsWith("40", hex, StringComparison.Ordinal);
        var decrypted = await host.Serializer.DecryptAsync(
            encoded,
            DecryptionParameters(privateKey),
            CancellationToken.None
        );
        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Equal(contentAlgorithm, decrypted.Algorithm.Identifier);
        Assert.Same(privateKey, decrypted.Key);
    }

    [Fact]
    public async Task EncodeEncrypt_PartyUHeader_Decrypts()
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "P-256");
        var headers = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.PartyUIdentity] = CoseValue.FromByteString(CoseTestKeys.Hex(PartyU)),
        };

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            Recipients(CoseAlgorithms.A128Gcm, publicKey, headers),
            new CoseEncodingParameters()
        );

        var decrypted = host.Serializer.Decrypt(encoded, DecryptionParameters(privateKey));
        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Fact]
    public async Task EncodeEncrypt_ChangedPartyU_FailsDecryption()
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "P-256");
        var headers = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.PartyUIdentity] = CoseValue.FromByteString(CoseTestKeys.Hex(PartyU)),
        };

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            Recipients(CoseAlgorithms.A128Gcm, publicKey, headers),
            new CoseEncodingParameters()
        );

        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        var changed = hex.Replace(PartyU, "B1" + PartyU[2..], StringComparison.Ordinal);
        Assert.NotEqual(hex, changed);
        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(CoseTestKeys.Hex(changed), DecryptionParameters(privateKey))
        );
        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    [Theory]
    [InlineData(-1, "The ephemeral key header parameter is set by the library.")] // an ephemeral key the caller sets
    [InlineData(
        -20,
        "The salt, or a PartyU or PartyV header parameter, of the recipient has a type it may not have."
    )] // a text salt
    [InlineData(
        -21,
        "The salt, or a PartyU or PartyV header parameter, of the recipient has a type it may not have."
    )] // a text PartyU identity
    public async Task EncodeEncrypt_InvalidEcdhRecipientHeader_Throws(int label, string message)
    {
        await using var host = new CoseTestHost();
        var publicKey = CreateKeys(host, "P-256").Public;
        var recipients = Recipients(
            CoseAlgorithms.A128Gcm,
            publicKey,
            new() { [label] = CoseValue.FromTextString("text") }
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt(Content, recipients, new CoseEncodingParameters())
        );

        Assert.Equal("recipients", exception.ParamName);
        Assert.StartsWith(message, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EncodeEncrypt_EcdhEsRecipientWithAnotherRecipient_Throws()
    {
        await using var host = new CoseTestHost();
        var publicKey = CreateKeys(host, "P-256").Public;
        var aesKey = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");
        var recipients = new CoseRecipients(
            CoseAlgorithms.A128Gcm,
            [
                new CoseRecipient(new(publicKey, CoseAlgorithms.EcdhEsHkdf256)),
                new CoseRecipient(new(aesKey, CoseAlgorithms.A128Kw)),
            ]
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt(Content, recipients, new CoseEncodingParameters())
        );

        Assert.Equal("recipients", exception.ParamName);
        Assert.StartsWith(
            "A direct recipient must be the only recipient of a message.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    #endregion

    #region Decrypt Tests

    // The message is RFC 9052 Appendix C.4.1's COSE_Encrypt shape, hand-built: its protected bucket {1: 1}, its IV and
    // a 36-byte zero ciphertext are the base, and its one recipient is built here, with the protected bucket {1: -25}
    // and the row's unprotected bucket and ciphertext.
    [Theory]
    [InlineData(
        "A0",
        "40",
        "invalid_header",
        "An ECDH-ES recipient carries no ephemeral key.",
        null
    )] // no ephemeral key
    [InlineData(
        "A12043010203",
        "40",
        "invalid_header",
        "The ephemeral key of a recipient is not a public key the package reads.",
        "The CBOR data item is not a map."
    )] // an ephemeral key that is a byte string
    [InlineData(
        "A120A4010220012158200000000000000000000000000000000000000000000000000000000000000001"
            + "22F5",
        "40",
        "invalid_header",
        "The ephemeral key of a recipient is not a public key the package reads.",
        "The x-coordinate of a compressed point is not on its curve."
    )] // a compressed point off its curve
    [InlineData(
        "A120" + "A40102201863215820" + CoseTestKeys.EcP256X + "225820" + CoseTestKeys.EcP256Y,
        "40",
        "invalid_header",
        "The ephemeral key of a recipient is not a public key the package reads.",
        "The curve of the COSE_Key is not registered."
    )] // an unknown curve
    [InlineData(
        "A120A30102215820" + CoseTestKeys.EcP256X + "22F5",
        "40",
        "invalid_header",
        "The ephemeral key of a recipient is not a public key the package reads.",
        "A compressed point names no curve or no x-coordinate."
    )] // a compressed point with no curve
    [InlineData(
        "A120A30102200122F5",
        "40",
        "invalid_header",
        "The ephemeral key of a recipient is not a public key the package reads.",
        "A compressed point names no curve or no x-coordinate."
    )] // a compressed point with no x
    [InlineData(
        "A220" + P256Key + "336474657874",
        "40",
        "invalid_header",
        "The salt of a recipient is not a byte string.",
        null
    )] // a text salt
    [InlineData(
        "A220" + P256Key + "346474657874",
        "40",
        "invalid_header",
        "A PartyU or PartyV value of a recipient has a type it may not have.",
        null
    )] // a text PartyU identity
    [InlineData(
        "A120" + P256Key,
        "43010203",
        "invalid_message",
        "A direct recipient carries ciphertext.",
        null
    )] // a recipient with ciphertext
    [InlineData("A120" + P256Key, "40", "decryption_failed", "The message does not decrypt.", null)] // the ephemeral key of another message
    public async Task Decrypt_EcdhEsRecipient_FailsWithItsCode(
        string unprotected,
        string third,
        string failureCode,
        string message,
        string? innerMessage
    )
    {
        await using var host = new CoseTestHost();
        var encoded =
            "D8608443A10101A1054C02D1F7E6F26C43D4868D87CE5824"
            + new string('0', 72)
            + "818344A1013818"
            + unprotected
            + third;

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(
                CoseTestKeys.Hex(encoded),
                DecryptionParameters(CreateKeys(host, "P-256").Private)
            )
        );

        Assert.Equal(failureCode, exception.FailureCode);
        Assert.Equal(message, exception.Message);
        Assert.Equal(innerMessage, exception.InnerException?.Message);
    }

    [Fact]
    public async Task Decrypt_KeyAgreementThrowsForOneKey_TriesTheNextKey()
    {
        await using var host = new CoseTestHost();
        var (goodKey, publicKey) = CreateKeys(host, "P-256");
        var badKey = CreateKeys(host, "P-521").Private;
        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            Recipients(CoseAlgorithms.A128Gcm, publicKey),
            new CoseEncodingParameters()
        );
        var parameters = DecryptionParameters(badKey, goodKey);

        var decrypted = host.Serializer.Decrypt(encoded, parameters);

        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Same(goodKey, decrypted.Key);
    }

    [Fact]
    public async Task Decrypt_KeyAgreementThrowsForTheOnlyKey_FailsDecryption()
    {
        await using var host = new CoseTestHost();
        var publicKey = CreateKeys(host, "P-256").Public;
        var badKey = CreateKeys(host, "P-521").Private;
        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            Recipients(CoseAlgorithms.A128Gcm, publicKey),
            new CoseEncodingParameters()
        );

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(encoded, DecryptionParameters(badKey))
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    #endregion

    #region Mac Tests

    [Fact]
    public async Task EncodeMac_EcdhEsRecipient_Throws()
    {
        await using var host = new CoseTestHost();
        var recipients = Recipients(CoseAlgorithms.HmacSha256, CreateKeys(host, "P-256").Public);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeMac(Content, recipients, new CoseEncodingParameters())
        );

        Assert.Equal("recipients", exception.ParamName);
    }

    [Fact]
    public async Task Verify_MacWithEcdhEsRecipient_FindsNoKey()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhEsHkdf256],
            Keys = [CreateKeys(host, "P-256").Private],
        };
        // HMAC 256/256, an empty payload and tag, and one ECDH-ES + HKDF-256 recipient.
        var message = CoseTestKeys.Hex("D8618543A10105A04040818344A1013818A120" + P256Key + "40");

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(message, parameters)
        );

        Assert.Equal(CoseFailureCodes.KeyNotFound, exception.FailureCode);
    }

    #endregion
}
