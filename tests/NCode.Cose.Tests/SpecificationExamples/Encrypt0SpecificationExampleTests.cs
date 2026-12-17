// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Encrypt0</c> against the examples the cose-wg Examples repository publishes: each example whose
/// algorithm the package implements decrypts as published, each example that the package refuses fails with its
/// failure code, and since AES-GCM is deterministic for a given nonce, encrypting the published plaintext again with
/// the published nonce produces the published bytes.
/// </summary>
public sealed class Encrypt0SpecificationExampleTests
{
    /// <summary>
    /// The nonce every example draws, its published random stream.
    /// </summary>
    private const string Iv = "02D1F7E6F26C43D4868D87CE";

    /// <summary>
    /// Gets the plaintext every example encrypts, <c>This is the content.</c>.
    /// </summary>
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Decrypts a published message with its key, reading an untagged message as a <c>COSE_Encrypt0</c>.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="message">The published message, in hexadecimal.</param>
    /// <param name="key">The name of the example key, one of the constants of
    /// <see cref="SpecificationExampleKeys"/>.</param>
    /// <param name="algorithm">The one content encryption algorithm the decryption permits.</param>
    /// <param name="externalAad">The external authenticated data, in hexadecimal.</param>
    /// <returns>The decrypted message.</returns>
    private static CoseVerifiedMessage Decrypt(
        CoseTestHost host,
        string message,
        string key,
        int algorithm,
        string externalAad
    ) =>
        host.Serializer.Decrypt(
            CoseTestKeys.Hex(message),
            new CoseDecryptionParameters
            {
                ValidAlgorithms = [algorithm],
                Keys = [SpecificationExampleKeys.Create(host, key, null)],
                ExternalAad = CoseTestKeys.Hex(externalAad),
                UntaggedMessageType = CoseMessageType.Encrypt0,
            }
        );

    #region Decrypt Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgAesGcmEnc02,
        SpecificationExampleKeys.Aes192,
        CoseAlgorithmIdentifiers.A192Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesGcmEnc03,
        SpecificationExampleKeys.Aes256,
        CoseAlgorithmIdentifiers.A256Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgEncPass02,
        SpecificationExampleKeys.Aes128,
        CoseAlgorithmIdentifiers.A128Gcm,
        CoseVectors.CoseWgEncryptExternalAad
    )]
    public async Task Decrypt_PublishedExample_ReturnsThePlaintext(
        string message,
        string key,
        int algorithm,
        string externalAad
    )
    {
        await using var host = new CoseTestHost();

        var decrypted = Decrypt(host, message, key, algorithm, externalAad);

        Assert.Equal(Content, decrypted.Content.ToArray());
        Assert.Equal(algorithm, decrypted.Algorithm.Identifier);
    }

    [Theory]
    [InlineData(CoseVectors.CoseWgAesGcmEnc04, CoseFailureCodes.DecryptionFailed)]
    [InlineData(CoseVectors.CoseWgEncFail03, CoseFailureCodes.AlgorithmNotPermitted)]
    [InlineData(CoseVectors.CoseWgEncFail04, CoseFailureCodes.UnsupportedAlgorithm)]
    [InlineData(CoseVectors.CoseWgEncFail06, CoseFailureCodes.DecryptionFailed)]
    [InlineData(CoseVectors.CoseWgEncFail07, CoseFailureCodes.DecryptionFailed)]
    [InlineData(CoseVectors.CoseWgEncPass01, CoseFailureCodes.UnprotectedAlgorithm)]
    [InlineData(CoseVectors.CoseWgEncPass03, CoseFailureCodes.UnprotectedAlgorithm)]
    public async Task Decrypt_RefusedExample_ThrowsItsFailureCode(
        string message,
        string failureCode
    )
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            Decrypt(
                host,
                message,
                SpecificationExampleKeys.Aes128,
                CoseAlgorithmIdentifiers.A128Gcm,
                ""
            )
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    #endregion

    #region EncodeEncrypt0 Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgAesGcmEnc02,
        SpecificationExampleKeys.Aes192,
        CoseAlgorithmIdentifiers.A192Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgAesGcmEnc03,
        SpecificationExampleKeys.Aes256,
        CoseAlgorithmIdentifiers.A256Gcm,
        ""
    )]
    [InlineData(
        CoseVectors.CoseWgEncPass02,
        SpecificationExampleKeys.Aes128,
        CoseAlgorithmIdentifiers.A128Gcm,
        CoseVectors.CoseWgEncryptExternalAad
    )]
    public async Task EncodeEncrypt0_PublishedExample_ProducesThePublishedBytes(
        string message,
        string key,
        int algorithm,
        string externalAad
    )
    {
        var random = new QueueRandomSource();
        random.Enqueue(Iv);
        await using var host = new CoseTestHost(randomSource: random);
        Assert.True(host.Algorithms.TryGet(algorithm, out var binding));
        var credentials = new CoseCredentials(
            SpecificationExampleKeys.Create(host, key, null),
            binding.Algorithm
        );

        var encoded = host.Serializer.EncodeEncrypt0(
            Content,
            credentials,
            new CoseEncodingParameters { ExternalAad = CoseTestKeys.Hex(externalAad) }
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
    }

    #endregion
}
