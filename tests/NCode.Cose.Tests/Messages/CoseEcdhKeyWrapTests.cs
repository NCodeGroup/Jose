// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose.Tests.Messages;

/// <summary>
/// Proves the ECDH-ES and ECDH-SS + AES key wrap recipients of RFC 9053 §6.4.1 on <c>COSE_Encrypt</c> and
/// <c>COSE_Mac</c> (ADR-1743).
/// </summary>
public sealed class CoseEcdhKeyWrapTests
{
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    private static int[] KeyDistributionAlgorithms { get; } =
    [
        CoseAlgorithmIdentifiers.EcdhEsA128Kw,
        CoseAlgorithmIdentifiers.EcdhEsA192Kw,
        CoseAlgorithmIdentifiers.EcdhEsA256Kw,
        CoseAlgorithmIdentifiers.EcdhSsA128Kw,
        CoseAlgorithmIdentifiers.EcdhSsA192Kw,
        CoseAlgorithmIdentifiers.EcdhSsA256Kw,
        CoseAlgorithmIdentifiers.A128Kw,
    ];

    private static CoseAlgorithm Descriptor(int identifier) =>
        identifier switch
        {
            CoseAlgorithmIdentifiers.EcdhEsA128Kw => CoseAlgorithms.EcdhEsA128Kw,
            CoseAlgorithmIdentifiers.EcdhEsA192Kw => CoseAlgorithms.EcdhEsA192Kw,
            CoseAlgorithmIdentifiers.EcdhEsA256Kw => CoseAlgorithms.EcdhEsA256Kw,
            CoseAlgorithmIdentifiers.EcdhSsA128Kw => CoseAlgorithms.EcdhSsA128Kw,
            CoseAlgorithmIdentifiers.EcdhSsA192Kw => CoseAlgorithms.EcdhSsA192Kw,
            _ => CoseAlgorithms.EcdhSsA256Kw,
        };

    /// <summary>Creates a P-256 private key and its public half under a key id.</summary>
    private static (SecretKey Private, SecretKey Public) CreateKeys(CoseTestHost host, string keyId)
    {
        var metadata = new KeyMetadata { KeyId = keyId };
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = ECDsa.Create(ecdsa.ExportParameters(includePrivateParameters: false));
        return (
            host.KeyFactory.CreateEcc(metadata, ecdsa),
            host.KeyFactory.CreateEccPublicKey(metadata, publicKey)
        );
    }

    /// <summary>Creates one recipient, with the sender key when the algorithm is ECDH-SS.</summary>
    private static CoseRecipient Recipient(int algorithm, SecretKey key, SecretKey senderKey) =>
        new(new(key, Descriptor(algorithm)))
        {
            SenderKey = algorithm <= CoseAlgorithmIdentifiers.EcdhSsA128Kw ? senderKey : null,
        };

    private static CoseDecryptionParameters DecryptionParameters(
        SecretKey key,
        params SecretKey[] senderKeys
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
            Keys = [key],
            SenderKeys = senderKeys,
        };

    [Theory]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA128Kw)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA192Kw)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA256Kw)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA128Kw)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA192Kw)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA256Kw)]
    public async Task EncodeEncrypt_KeyWrapRecipient_RoundTrips(int algorithm)
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "recipient");
        var (senderPrivate, senderPublic) = CreateKeys(host, "sender");

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [Recipient(algorithm, publicKey, senderPrivate)]
            ),
            new CoseEncodingParameters()
        );

        var hex = BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper);
        Assert.Contains($"8344A10138{-1 - algorithm:X2}", hex, StringComparison.Ordinal);
        Assert.Matches("5818[0-9A-F]{48}$", hex);
        var parameters = DecryptionParameters(privateKey, senderPublic);
        Assert.Equal(Content, host.Serializer.Decrypt(encoded, parameters).Content.ToArray());
        var decrypted = await host.Serializer.DecryptAsync(
            encoded,
            parameters,
            CancellationToken.None
        );
        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Same(privateKey, decrypted.Key);
    }

    [Theory]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA256Kw)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA128Kw)]
    public async Task EncodeMac_KeyWrapRecipient_RoundTrips(int algorithm)
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "recipient");
        var (senderPrivate, senderPublic) = CreateKeys(host, "sender");

        var encoded = host.Serializer.EncodeMac(
            Content,
            new CoseRecipients(
                CoseAlgorithms.HmacSha256,
                [Recipient(algorithm, publicKey, senderPrivate)]
            ),
            new CoseEncodingParameters()
        );

        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
            Keys = [privateKey],
            SenderKeys = [senderPublic],
        };
        Assert.Equal(Content, host.Serializer.Verify(encoded, parameters).Content.ToArray());
        var verified = await host.Serializer.VerifyAsync(
            encoded,
            parameters,
            CancellationToken.None
        );
        Assert.Equal(Content, verified.Content.ToArray());
    }

    [Fact]
    public async Task EncodeEncrypt_KeyWrapRecipientBesideAesKeyWrap_EachKeyDecrypts()
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "recipient");
        var aes = CoseTestKeys.CreateSymmetric(host.KeyFactory, CoseTestKeys.AesKey, "aes");

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [
                    new CoseRecipient(new(publicKey, CoseAlgorithms.EcdhEsA128Kw)),
                    new CoseRecipient(new(aes, CoseAlgorithms.A128Kw)),
                ]
            ),
            new CoseEncodingParameters()
        );

        SecretKey[] keys = [privateKey, aes];
        foreach (var key in keys)
        {
            var decrypted = host.Serializer.Decrypt(encoded, DecryptionParameters(key));
            Assert.Equal(Content, decrypted.Content.ToArray());
            Assert.Same(key, decrypted.Key);
        }
    }

    [Theory]
    [InlineData(CoseAlgorithmIdentifiers.EcdhEsA128Kw, false)]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA256Kw, true)]
    public async Task Decrypt_OtherKeyOrNoSenderKey_FailsDecryption(int algorithm, bool dropSender)
    {
        await using var host = new CoseTestHost();
        var (privateKey, publicKey) = CreateKeys(host, "recipient");
        var (otherKey, _) = CreateKeys(host, "recipient");
        var (senderPrivate, senderPublic) = CreateKeys(host, "sender");
        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            new CoseRecipients(
                CoseAlgorithms.A128Gcm,
                [Recipient(algorithm, publicKey, senderPrivate)]
            ),
            new CoseEncodingParameters()
        );

        var parameters = dropSender
            ? DecryptionParameters(privateKey)
            : DecryptionParameters(otherKey, senderPublic);
        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(encoded, parameters)
        );

        Assert.Equal(CoseFailureCodes.DecryptionFailed, exception.FailureCode);
    }

    [Theory]
    [InlineData(
        CoseAlgorithmIdentifiers.EcdhEsA128Kw,
        "Only an ECDH-SS recipient takes a sender key."
    )]
    [InlineData(CoseAlgorithmIdentifiers.EcdhSsA128Kw, "An ECDH-SS recipient needs a sender key.")]
    public async Task EncodeEncrypt_WrongSenderKeyUse_Throws(int algorithm, string message)
    {
        await using var host = new CoseTestHost();
        var publicKey = CreateKeys(host, "recipient").Public;
        var senderKey =
            algorithm == CoseAlgorithmIdentifiers.EcdhEsA128Kw
                ? CreateKeys(host, "sender").Private
                : null;
        var recipients = new CoseRecipients(
            CoseAlgorithms.A128Gcm,
            [new CoseRecipient(new(publicKey, Descriptor(algorithm))) { SenderKey = senderKey }]
        );

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeEncrypt(Content, recipients, new CoseEncodingParameters())
        );

        Assert.Equal("recipients", exception.ParamName);
        Assert.StartsWith(message, exception.Message, StringComparison.Ordinal);
    }
}
