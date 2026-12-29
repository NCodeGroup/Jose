// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

/// <summary>
/// Proves the direct ECDH-ES and ECDH-SS + HKDF recipients of RFC 9053 §6.3.1 on <c>COSE_Encrypt</c> and
/// <c>COSE_Mac</c>.
/// </summary>
public sealed class CoseEcdhDirectTests
{
    // The cose-wg key X25519-bob as PKCS #8 (RFC 8410); a sender may encrypt to the private key too.
    private const string X25519Pkcs8 =
        "302E020100300506032B656E0422042058AB087E624A8A4B79E17F8B83800EE66F3BB1292618B6FD1C2F8B27FF88E06B";
    private const string P256Key =
        "A401022001215820" + CoseTestKeys.EcP256X + "225820" + CoseTestKeys.EcP256Y;
    private const string PartyU = "A1A2A3A4A5A6A7A8A9AAABACADAEAFB0";

    // The private X25519 key X25519-alice of the cose-wg X25519-tests, in PKCS #8.
    private const string X25519SenderPkcs8 =
        "302E020100300506032B656E0422042070076D0A7318A57D3C16C17251B26645DF4C2F87EBC0992AB177FBA51DB92C6A";

    // The static key id (-3) "sender", and a 64-byte PartyU nonce (-22), as they open in a recipient header map.
    private const string SenderKeyIdEntry = "224673656E646572";
    private const string NonceEntryStart = "355840";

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
                CoseAlgorithmIdentifiers.EcdhSsHkdf256,
                CoseAlgorithmIdentifiers.EcdhSsHkdf512,
            ],
            Keys = keys,
        };

    /// <summary>Creates parameters that decrypt an ECDH-SS recipient with one key and one accepted sender key.</summary>
    private static CoseDecryptionParameters SenderDecryptionParameters(
        SecretKey key,
        SecretKey senderKey
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm, CoseAlgorithmIdentifiers.A256Gcm],
            ValidKeyDistributionAlgorithms =
            [
                CoseAlgorithmIdentifiers.EcdhSsHkdf256,
                CoseAlgorithmIdentifiers.EcdhSsHkdf512,
            ],
            Keys = [key],
            SenderKeys = [senderKey],
        };

    /// <summary>Creates a sender's private key and its public half on a curve, under a key id.</summary>
    private static (SecretKey Private, SecretKey Public) CreateSenderKeys(
        CoseTestHost host,
        string curve,
        string? keyId = "sender"
    )
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        if (curve == "X25519")
        {
            Assert.True(host.SecretKeyTypes.TryGet("okp", out var okp));
            var key = okp.DeserializeKeyMaterial(
                metadata,
                SecretEncodings.Pkcs8,
                CoseTestKeys.Hex(X25519SenderPkcs8)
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

    /// <summary>Creates one ECDH-SS recipient, ECDH-SS + HKDF-256 unless an algorithm is given.</summary>
    private static CoseRecipients StaticRecipients(
        CoseAlgorithm content,
        SecretKey key,
        SecretKey? senderKey,
        Dictionary<CoseLabel, CoseValue>? headers = null,
        CoseAlgorithm? algorithm = null
    ) =>
        new(
            content,
            [
                new CoseRecipient(new(key, algorithm ?? CoseAlgorithms.EcdhSsHkdf256))
                {
                    UnprotectedHeaders = headers ?? [],
                    SenderKey = senderKey,
                },
            ]
        );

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
    [InlineData(-2, "The static key and static key id header parameters are set by the library.")] // a static key
    [InlineData(-3, "The static key and static key id header parameters are set by the library.")] // a static key id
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

    [Theory]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsHkdf256, "P-256", CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsHkdf512, "P-256", CoseAlgorithmIdentifiers.A256Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsHkdf256, "P-521", CoseAlgorithmIdentifiers.A256Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsHkdf512, "P-521", CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsHkdf256, "X25519", CoseAlgorithmIdentifiers.A128Gcm)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsHkdf512, "X25519", CoseAlgorithmIdentifiers.A256Gcm)]
    public async Task EncodeEncrypt_EcdhSsRecipient_RoundTrips(
        int algorithm,
        string curve,
        int contentAlgorithm
    )
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, curve);
        var (senderPrivate, senderPublic) = CreateSenderKeys(host, curve);
        var content =
            contentAlgorithm == CoseAlgorithmIdentifiers.A128Gcm
                ? CoseAlgorithms.A128Gcm
                : CoseAlgorithms.A256Gcm;
        var ecdh =
            algorithm == CoseAlgorithmIdentifiers.EcdhSsHkdf256
                ? CoseAlgorithms.EcdhSsHkdf256
                : CoseAlgorithms.EcdhSsHkdf512;

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            StaticRecipients(content, publicKey, senderPrivate, algorithm: ecdh),
            new CoseEncodingParameters()
        );

        // One recipient: alg in its protected bucket, the sender's key id, a nonce and a kid, and no ciphertext.
        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        Assert.Contains($"818344A10138{-1 - algorithm:X2}A3", hex, StringComparison.Ordinal);
        Assert.Contains(SenderKeyIdEntry, hex, StringComparison.Ordinal);
        Assert.Contains(NonceEntryStart, hex, StringComparison.Ordinal);
        Assert.EndsWith("40", hex, StringComparison.Ordinal);
        var decrypted = await host.Serializer.DecryptAsync(
            encoded,
            SenderDecryptionParameters(privateKey, senderPublic),
            CancellationToken.None
        );
        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Equal(contentAlgorithm, decrypted.Algorithm.Identifier);
        Assert.Same(privateKey, decrypted.Key);
    }

    [Fact]
    public async Task EncodeEncrypt_EcdhSsSenderKeyWithoutKeyId_CarriesTheStaticKey()
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "P-256");
        var senderKey = CreateSenderKeys(host, "P-256", keyId: null).Private;

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            StaticRecipients(CoseAlgorithms.A128Gcm, publicKey, senderKey),
            new CoseEncodingParameters()
        );

        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        Assert.Contains("818344A101381AA3", hex, StringComparison.Ordinal);
        Assert.Contains("21A40102200121", hex, StringComparison.Ordinal);
        var decrypted = host.Serializer.Decrypt(encoded, DecryptionParameters(privateKey));
        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Theory]
    [InlineData("none", "An ECDH-SS recipient needs a sender key.")]
    [InlineData(
        "aes",
        "The key agreement that accepts the recipient key does not accept the sender key."
    )]
    [InlineData(
        "X25519",
        "The key agreement that accepts the recipient key does not accept the sender key."
    )]
    [InlineData("P-521", "The sender key agrees no shared secret with the recipient key.")]
    public async Task EncodeEncrypt_InvalidEcdhSsSenderKey_Throws(string sender, string message)
    {
        await using var host = new CoseTestHost();
        var publicKey = CreateKeys(host, "P-256").Public;
        var senderKey = sender switch
        {
            "none" => null,
            "aes" => CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes"),
            _ => CreateSenderKeys(host, sender).Private,
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt(
                Content,
                StaticRecipients(CoseAlgorithms.A128Gcm, publicKey, senderKey),
                new CoseEncodingParameters()
            )
        );

        Assert.Equal("recipients", exception.ParamName);
        Assert.StartsWith(message, exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(-20)]
    [InlineData(-22)]
    public async Task EncodeEncrypt_EcdhSsCallerSaltOrNonce_DrawsNoNonce(int label)
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "P-256");
        var (senderPrivate, senderPublic) = CreateSenderKeys(host, "P-256");
        var headers = new Dictionary<CoseLabel, CoseValue>
        {
            [label] = CoseValue.FromByteString(CoseTestKeys.Hex(PartyU)),
        };

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            StaticRecipients(CoseAlgorithms.A128Gcm, publicKey, senderPrivate, headers),
            new CoseEncodingParameters()
        );

        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        Assert.DoesNotContain(NonceEntryStart, hex, StringComparison.Ordinal);
        Assert.Contains("50" + PartyU, hex, StringComparison.Ordinal);
        var decrypted = host.Serializer.Decrypt(
            encoded,
            SenderDecryptionParameters(privateKey, senderPublic)
        );
        Assert.Equal(Content, decrypted.Content.ToArray());
    }

    [Theory]
    [InlineData("ecdh-es")]
    [InlineData("a128kw")]
    public async Task EncodeEncrypt_SenderKeyOnAnotherRecipient_Throws(string kind)
    {
        await using var host = new CoseTestHost();
        var credentials =
            kind == "ecdh-es"
                ? new CoseCredentials(
                    CreateKeys(host, "P-256").Public,
                    CoseAlgorithms.EcdhEsHkdf256
                )
                : new CoseCredentials(
                    CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes"),
                    CoseAlgorithms.A128Kw
                );
        var recipients = new CoseRecipients(
            CoseAlgorithms.A128Gcm,
            [new CoseRecipient(credentials) { SenderKey = CreateSenderKeys(host, "P-256").Private }]
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt(Content, recipients, new CoseEncodingParameters())
        );

        Assert.Equal("recipients", exception.ParamName);
        Assert.StartsWith(
            "Only an ECDH-SS recipient takes a sender key.",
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

    // A hand-built message with one ECDH-SS + HKDF-256 recipient: the protected bucket {1: -27}, and the row's
    // unprotected bucket; 3541AA is a one-byte PartyU nonce and 3341AA a one-byte salt.
    [Theory]
    [InlineData(
        "A13541AA",
        "invalid_header",
        "An ECDH-SS recipient carries not exactly one of a static key and a static key id.",
        null
    )] // neither
    [InlineData(
        "A321" + P256Key + "22417A3541AA",
        "invalid_header",
        "An ECDH-SS recipient carries not exactly one of a static key and a static key id.",
        null
    )] // both
    [InlineData(
        "A121" + P256Key,
        "invalid_header",
        "An ECDH-SS recipient carries neither a salt nor a PartyU nonce.",
        null
    )] // no salt and no nonce
    [InlineData(
        "A222617A3541AA",
        "invalid_header",
        "The static key id of a recipient is not a byte string.",
        null
    )] // a text static key id
    [InlineData(
        "A221430102033541AA",
        "invalid_header",
        "The static key of a recipient is not a public key the package reads.",
        "The CBOR data item is not a map."
    )] // a byte string static key
    [InlineData(
        "A221" + P256Key + "3341AA",
        "decryption_failed",
        "The message does not decrypt.",
        null
    )] // a salt and another message's static key
    [InlineData(
        "A221" + P256Key + "3541AA",
        "decryption_failed",
        "The message does not decrypt.",
        null
    )] // a nonce and another message's static key
    [InlineData("A222417A3541AA", "decryption_failed", "The message does not decrypt.", null)] // a static key id no sender key has
    public async Task Decrypt_EcdhSsRecipient_FailsWithItsCode(
        string unprotected,
        string failureCode,
        string message,
        string? innerMessage
    )
    {
        await using var host = new CoseTestHost();
        var encoded =
            "D8608443A10101A1054C02D1F7E6F26C43D4868D87CE5824"
            + new string('0', 72)
            + "818344A101381A"
            + unprotected
            + "40";

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(
                CoseTestKeys.Hex(encoded),
                SenderDecryptionParameters(
                    CreateKeys(host, "P-256").Private,
                    CreateSenderKeys(host, "P-256").Public
                )
            )
        );

        Assert.Equal(failureCode, exception.FailureCode);
        Assert.Equal(message, exception.Message);
        Assert.Equal(innerMessage, exception.InnerException?.Message);
    }

    [Fact]
    public async Task Decrypt_EcdhSsSenderKeyOfIncompatibleType_FailsDecryption()
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "P-256");
        var senderPrivate = CreateSenderKeys(host, "P-256").Private;
        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            StaticRecipients(CoseAlgorithms.A128Gcm, publicKey, senderPrivate),
            new CoseEncodingParameters()
        );
        var symmetricSender = CoseTestKeys.CreateSymmetric(
            host.KeyFactory,
            CoseTestKeys.AesKey,
            "sender"
        );

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(
                encoded,
                SenderDecryptionParameters(privateKey, symmetricSender)
            )
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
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

    [Theory]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsHkdf256,
        "P-256",
        CoseAlgorithmIdentifiers.HmacSha256
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsHkdf512,
        "P-521",
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsHkdf256,
        "X25519",
        CoseAlgorithmIdentifiers.HmacSha384
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsHkdf256,
        "P-256",
        CoseAlgorithmIdentifiers.HmacSha384
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsHkdf512,
        "P-521",
        CoseAlgorithmIdentifiers.HmacSha256
    )]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhSsHkdf512,
        "X25519",
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    public async Task EncodeMac_EcdhRecipient_RoundTrips(
        int algorithm,
        string curve,
        int macAlgorithm
    )
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, curve);
        var (senderPrivate, senderPublic) = CreateSenderKeys(host, curve);
        Assert.True(host.Algorithms.TryGet(algorithm, out var ecdh));
        Assert.True(host.Algorithms.TryGet(macAlgorithm, out var mac));
        var isStatic = algorithm <= CoseAlgorithmIdentifiers.EcdhSsHkdf256;
        var recipients = new CoseRecipients(
            mac.Algorithm,
            [
                new CoseRecipient(new(publicKey, ecdh.Algorithm))
                {
                    SenderKey = isStatic ? senderPrivate : null,
                },
            ]
        );
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [macAlgorithm],
            ValidKeyDistributionAlgorithms = [algorithm],
            Keys = [privateKey],
            SenderKeys = [senderPublic],
        };

        var encoded = host.Serializer.EncodeMac(Content, recipients, new CoseEncodingParameters());

        // One recipient: alg in its protected bucket, and no ciphertext.
        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        Assert.Contains($"818344A10138{-1 - algorithm:X2}", hex, StringComparison.Ordinal);
        Assert.EndsWith("40", hex, StringComparison.Ordinal);
        var verified = host.Serializer.Verify(encoded, parameters);
        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Equal(macAlgorithm, verified.Algorithm.Identifier);
        Assert.Same(privateKey, verified.Key);
        var verifiedAsync = await host.Serializer.VerifyAsync(
            encoded,
            parameters,
            CancellationToken.None
        );
        Assert.Equal(Content, verifiedAsync.Content.ToArray());
        Assert.Same(privateKey, verifiedAsync.Key);
    }

    [Fact]
    public async Task Verify_MacWithChangedContent_FailsWithInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "P-256");
        var encoded = host.Serializer.EncodeMac(
            Content,
            Recipients(CoseAlgorithms.HmacSha256, publicKey),
            new CoseEncodingParameters()
        );
        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        var changedHex = hex.Replace(
            CoseTestKeys.Content,
            "00" + CoseTestKeys.Content[2..],
            StringComparison.Ordinal
        );
        Assert.NotEqual(hex, changedHex);
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhEsHkdf256],
            Keys = [privateKey],
        };

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(CoseTestKeys.Hex(changedHex), parameters)
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
    }

    [Fact]
    public async Task Verify_MacEcdhSsWithUnknownSender_FailsWithInvalidSignature()
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "P-256");
        var encoded = host.Serializer.EncodeMac(
            Content,
            StaticRecipients(
                CoseAlgorithms.HmacSha256,
                publicKey,
                CreateSenderKeys(host, "P-256").Private
            ),
            new CoseEncodingParameters()
        );
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            ValidKeyDistributionAlgorithms = [CoseAlgorithmIdentifiers.EcdhSsHkdf256],
            Keys = [privateKey],
        };

        var exception = await Assert.ThrowsAsync<CoseException>(async () =>
            await host.Serializer.VerifyAsync(encoded, parameters, CancellationToken.None)
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
    }

    [Fact]
    public async Task EncodeMac_EcdhSsRecipientWithoutSenderKey_Throws()
    {
        await using var host = new CoseTestHost();
        var publicKey = CreateKeys(host, "P-256").Public;

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeMac(
                Content,
                StaticRecipients(CoseAlgorithms.HmacSha256, publicKey, null),
                new CoseEncodingParameters()
            )
        );

        Assert.Equal("recipients", exception.ParamName);
        Assert.StartsWith(
            "An ECDH-SS recipient needs a sender key.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    #endregion
}
