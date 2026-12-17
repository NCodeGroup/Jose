// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Encrypt</c> against the examples the cose-wg Examples repository publishes: each example whose
/// algorithms the package implements decrypts as published, each example that the package refuses fails with its
/// failure code, and where its key distribution is direct or AES key wrap, encrypting the published plaintext again
/// with the published content key and nonce produces the published bytes. RSAES-OAEP draws a random seed no test can
/// fix, so its examples only decrypt. The tests register RSAES-OAEP with SHA-1, which <c>AddCoseLibrary()</c> leaves to
/// the application.
/// </summary>
public sealed class EncryptSpecificationExampleTests
{
    /// <summary>
    /// The nonce of the examples whose key distribution is direct, their published random stream.
    /// </summary>
    private const string DirectIv = "02D1F7E6F26C43D4868D87CE";

    /// <summary>
    /// The nonce of the AES key wrap examples, the last value of their published random stream.
    /// </summary>
    private const string AesWrapIv = "DDDC08972DF9BE62855291A1";

    /// <summary>
    /// Gets the key distribution algorithms the examples use: direct, AES key wrap and RSAES-OAEP.
    /// </summary>
    private static int[] KeyDistributionAlgorithms { get; } =
    [
        CoseAlgorithmIdentifiers.Direct,
        CoseAlgorithmIdentifiers.A128Kw,
        CoseAlgorithmIdentifiers.A192Kw,
        CoseAlgorithmIdentifiers.A256Kw,
        CoseAlgorithmIdentifiers.RsaesOaepSha1,
        CoseAlgorithmIdentifiers.RsaesOaepSha256,
        CoseAlgorithmIdentifiers.RsaesOaepSha512,
    ];

    /// <summary>
    /// Gets the plaintext every example encrypts, <c>This is the content.</c>.
    /// </summary>
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Creates a test host that also registers RSAES-OAEP with SHA-1 and draws from <paramref name="random"/>.
    /// </summary>
    /// <param name="random">The random source, or <c>null</c> for the default one.</param>
    /// <returns>The test host.</returns>
    private static CoseTestHost CreateHost(QueueRandomSource? random = null) =>
        new(randomSource: random, extraAlgorithms: [CoseAlgorithms.RsaesOaepSha1]);

    /// <summary>
    /// Decrypts a published message with its recipient's key, reading an untagged message as a <c>COSE_Encrypt</c>.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="message">The published message, in hexadecimal.</param>
    /// <param name="key">The name of the example key, one of the constants of
    /// <see cref="SpecificationExampleKeys"/>.</param>
    /// <param name="keyId">The key identifier the message's recipient names.</param>
    /// <param name="algorithm">The one content encryption algorithm the decryption permits.</param>
    /// <param name="externalAad">The external authenticated data, in hexadecimal.</param>
    /// <returns>The decrypted message.</returns>
    private static CoseVerifiedMessage Decrypt(
        CoseTestHost host,
        string message,
        string key,
        string keyId,
        int algorithm,
        string externalAad
    ) =>
        host.Serializer.Decrypt(
            CoseTestKeys.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [algorithm],
                ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
                Keys = [SpecificationExampleKeys.Create(host, key, keyId)],
                ExternalAad = CoseTestKeys.Hex(externalAad),
                UntaggedMessageType = CoseMessageType.Encrypt,
            }
        );

    #region Decrypt Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgAesGcm02,
        SpecificationExampleKeys.Aes192,
        "sec-48",
        CoseAlgorithmIdentifiers.A192Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesGcm03,
        SpecificationExampleKeys.Aes256,
        "sec-64",
        CoseAlgorithmIdentifiers.A256Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap12805,
        SpecificationExampleKeys.Aes128,
        "our-secret",
        CoseAlgorithmIdentifiers.A192Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap19204,
        SpecificationExampleKeys.Aes192,
        "sec-192",
        CoseAlgorithmIdentifiers.A128Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap19205,
        SpecificationExampleKeys.Aes192,
        "sec-192",
        CoseAlgorithmIdentifiers.A192Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap25604,
        SpecificationExampleKeys.Hmac256,
        "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
        CoseAlgorithmIdentifiers.A128Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap25605,
        SpecificationExampleKeys.Hmac256,
        "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
        CoseAlgorithmIdentifiers.A192Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgEnvPass02,
        SpecificationExampleKeys.Aes128,
        "our-secret",
        CoseAlgorithmIdentifiers.A128Gcm,
        CoseVectors.CoseWgEncryptExternalAad
    )]
    [InlineData(
        CoseVectors.CoseWgRsaOaepSha1,
        SpecificationExampleKeys.Rsa,
        "meriadoc.brandybuck@rsa.example",
        CoseAlgorithmIdentifiers.A128Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgRsaOaepSha256,
        SpecificationExampleKeys.Rsa,
        "meriadoc.brandybuck@rsa.example",
        CoseAlgorithmIdentifiers.A128Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgRsaOaepSha512,
        SpecificationExampleKeys.Rsa,
        "meriadoc.brandybuck@rsa.example",
        CoseAlgorithmIdentifiers.A256Gcm,
        ""
    )]
    public async Task Decrypt_PublishedExample_ReturnsThePlaintext(
        string message,
        string key,
        string keyId,
        int algorithm,
        string externalAad
    )
    {
        await using var host = CreateHost();

        var decrypted = Decrypt(host, message, key, keyId, algorithm, externalAad);

        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Equal(algorithm, decrypted.Algorithm.Identifier);
    }

    [Theory]
    [InlineData(CoseVectors.CoseWgAesGcm04, CoseFailureCodes.DecryptionFailed)]
    [InlineData(CoseVectors.CoseWgAesGcm05, CoseFailureCodes.InvalidHeader)]
    [InlineData(CoseVectors.CoseWgEnvFail01, CoseFailureCodes.UnsupportedMessageType)]
    [InlineData(CoseVectors.CoseWgEnvFail03, CoseFailureCodes.AlgorithmNotPermitted)]
    [InlineData(CoseVectors.CoseWgEnvFail04, CoseFailureCodes.UnsupportedAlgorithm)]
    [InlineData(CoseVectors.CoseWgEnvFail06, CoseFailureCodes.DecryptionFailed)]
    [InlineData(CoseVectors.CoseWgEnvFail07, CoseFailureCodes.DecryptionFailed)]
    [InlineData(CoseVectors.CoseWgEnvPass01, CoseFailureCodes.UnprotectedAlgorithm)]
    [InlineData(CoseVectors.CoseWgEnvPass03, CoseFailureCodes.UnprotectedAlgorithm)]
    public async Task Decrypt_RefusedExample_ThrowsItsFailureCode(
        string message,
        string failureCode
    )
    {
        await using var host = CreateHost();

        var exception = Assert.Throws<CoseException>(() =>
            Decrypt(
                host,
                message,
                SpecificationExampleKeys.Aes128,
                "our-secret",
                CoseAlgorithmIdentifiers.A128Gcm,
                ""
            )
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    #endregion

    #region EncodeEncrypt Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgAesGcm02,
        SpecificationExampleKeys.Aes192,
        "sec-48",
        CoseAlgorithmIdentifiers.A192Gcm,
        CoseAlgorithmIdentifiers.Direct,
        null,
        DirectIv,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesGcm03,
        SpecificationExampleKeys.Aes256,
        "sec-64",
        CoseAlgorithmIdentifiers.A256Gcm,
        CoseAlgorithmIdentifiers.Direct,
        null,
        DirectIv,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgEnvPass02,
        SpecificationExampleKeys.Aes128,
        "our-secret",
        CoseAlgorithmIdentifiers.A128Gcm,
        CoseAlgorithmIdentifiers.Direct,
        null,
        DirectIv,
        CoseVectors.CoseWgEncryptExternalAad
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap12805,
        SpecificationExampleKeys.Aes128,
        "our-secret",
        CoseAlgorithmIdentifiers.A192Gcm,
        CoseAlgorithmIdentifiers.A128Kw,
        "7A1B4CF7C5F085E2A829685D99C1810251E162022A65CDB9",
        AesWrapIv,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap19204,
        SpecificationExampleKeys.Aes192,
        "sec-192",
        CoseAlgorithmIdentifiers.A128Gcm,
        CoseAlgorithmIdentifiers.A192Kw,
        "7A1B4CF77102CE028A0308C11D50A36F",
        AesWrapIv,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap19205,
        SpecificationExampleKeys.Aes192,
        "sec-192",
        CoseAlgorithmIdentifiers.A192Gcm,
        CoseAlgorithmIdentifiers.A192Kw,
        "7A1B4CF7C57BBE762A0E07902EB71215E9582EDABF21E6D4",
        AesWrapIv,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap25604,
        SpecificationExampleKeys.Hmac256,
        "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
        CoseAlgorithmIdentifiers.A128Gcm,
        CoseAlgorithmIdentifiers.A256Kw,
        "7A1B4CF7DCD2F9EC0F44B107B89BC7A5",
        AesWrapIv,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap25605,
        SpecificationExampleKeys.Hmac256,
        "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
        CoseAlgorithmIdentifiers.A192Gcm,
        CoseAlgorithmIdentifiers.A256Kw,
        "7A1B4CF7D3F44E14D7E01D160EB3B6A9FD6836C8E9AA27F2",
        AesWrapIv,
        ""
    )]
    public async Task EncodeEncrypt_PublishedExample_ProducesThePublishedBytes(
        string message,
        string key,
        string keyId,
        int algorithm,
        int keyDistributionAlgorithm,
        string? contentKey,
        string iv,
        string externalAad
    )
    {
        var random = new QueueRandomSource();
        if (contentKey is not null)
            random.Enqueue(contentKey);
        random.Enqueue(iv);
        await using var host = CreateHost(random);
        Assert.True(host.Algorithms.TryGet(algorithm, out var binding));
        Assert.True(host.Algorithms.TryGet(keyDistributionAlgorithm, out var keyDistribution));
        var recipient = new CoseRecipient(
            new CoseCredentials(
                SpecificationExampleKeys.Create(host, key, keyId),
                keyDistribution.Algorithm
            )
        );

        var encoded = host.Serializer.EncodeEncrypt(
            Content,
            new CoseRecipients(binding.Algorithm, [recipient]),
            new CoseEncodingParameters { ExternalAad = CoseTestKeys.Hex(externalAad) }
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion
}
