// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Mac</c> against the examples RFC 9052 Appendix C and the cose-wg Examples repository publish: each
/// example whose algorithms the package implements verifies as published, each example that the package refuses fails
/// with its failure code, and since HMAC and AES key wrap are deterministic, authenticating the published content again
/// with the published content key produces the published bytes.
/// </summary>
public sealed class MacSpecificationExampleTests
{
    /// <summary>
    /// The key distribution algorithms the examples use: direct and AES key wrap.
    /// </summary>
    private static int[] KeyDistributionAlgorithms { get; } =
    [
        CoseAlgorithmIdentifiers.Direct,
        CoseAlgorithmIdentifiers.A128Kw,
        CoseAlgorithmIdentifiers.A192Kw,
        CoseAlgorithmIdentifiers.A256Kw,
    ];

    /// <summary>
    /// Gets the content every example authenticates, <c>This is the content.</c>.
    /// </summary>
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Verifies a published message with its recipient's key, reading an untagged message as a <c>COSE_Mac</c>.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="message">The published message, in hexadecimal.</param>
    /// <param name="key">The name of the example key, one of the constants of
    /// <see cref="SpecificationExampleKeys"/>.</param>
    /// <param name="keyId">The key identifier the message's recipient names.</param>
    /// <param name="algorithm">The one MAC algorithm the verification permits.</param>
    /// <returns>The verified message.</returns>
    private static CoseVerifiedMessage Verify(
        CoseTestHost host,
        string message,
        string key,
        string keyId,
        int algorithm
    ) =>
        host.Serializer.Verify(
            CoseTestKeys.Hex(message),
            new CoseVerificationParameters
            {
                ValidAlgorithms = [algorithm],
                ValidKeyDistributionAlgorithms = KeyDistributionAlgorithms,
                Keys = [SpecificationExampleKeys.Create(host, key, keyId)],
                UntaggedMessageType = CoseMessageType.Mac,
            }
        );

    #region Verify Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgHmac02,
        SpecificationExampleKeys.Hmac384,
        "sec-48",
        CoseAlgorithmIdentifiers.HmacSha384
    )]
    [InlineData(
        CoseVectors.CoseWgHmac03,
        SpecificationExampleKeys.Hmac512,
        "sec-64",
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap12803,
        SpecificationExampleKeys.Aes128,
        "our-secret",
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap19203,
        SpecificationExampleKeys.Aes192,
        "sec-192",
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap25603,
        SpecificationExampleKeys.Hmac256,
        "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    public async Task Verify_PublishedExample_ReturnsTheContent(
        string message,
        string key,
        string keyId,
        int algorithm
    )
    {
        await using var host = new CoseTestHost();

        var verified = Verify(host, message, key, keyId, algorithm);

        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Equal(algorithm, verified.Algorithm.Identifier);
    }

    [Theory]
    [InlineData(CoseVectors.CoseWgMacFail01, CoseFailureCodes.InvalidMessage)]
    [InlineData(CoseVectors.CoseWgMacFail03, CoseFailureCodes.AlgorithmNotPermitted)]
    [InlineData(CoseVectors.CoseWgMacFail04, CoseFailureCodes.UnsupportedAlgorithm)]
    [InlineData(CoseVectors.CoseWgMacFail06, CoseFailureCodes.InvalidSignature)]
    [InlineData(CoseVectors.CoseWgMacFail07, CoseFailureCodes.InvalidSignature)]
    [InlineData(CoseVectors.CoseWgMacPass01, CoseFailureCodes.UnprotectedAlgorithm)]
    [InlineData(CoseVectors.CoseWgMacPass02, CoseFailureCodes.UnprotectedAlgorithm)]
    [InlineData(CoseVectors.CoseWgMacPass03, CoseFailureCodes.UnprotectedAlgorithm)]
    public async Task Verify_RefusedExample_ThrowsItsFailureCode(string message, string failureCode)
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            Verify(
                host,
                message,
                SpecificationExampleKeys.Hmac256,
                "our-secret",
                CoseAlgorithmIdentifiers.HmacSha256
            )
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    [Fact]
    public async Task Verify_MultiRecipientExample_ThrowsInvalidHeader()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            Verify(
                host,
                CoseVectors.Rfc9052C54MultiRecipientMac,
                SpecificationExampleKeys.Hmac256,
                "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
                CoseAlgorithmIdentifiers.HmacSha256
            )
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    #endregion

    #region EncodeMac Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgHmac02,
        SpecificationExampleKeys.Hmac384,
        "sec-48",
        CoseAlgorithmIdentifiers.HmacSha384,
        CoseAlgorithmIdentifiers.Direct,
        null
    )]
    [InlineData(
        CoseVectors.CoseWgHmac03,
        SpecificationExampleKeys.Hmac512,
        "sec-64",
        CoseAlgorithmIdentifiers.HmacSha512,
        CoseAlgorithmIdentifiers.Direct,
        null
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap12803,
        SpecificationExampleKeys.Aes128,
        "our-secret",
        CoseAlgorithmIdentifiers.HmacSha512,
        CoseAlgorithmIdentifiers.A128Kw,
        "DDDC08972DF9BE62855291A17A1B4CF767C2DC762CB551911893BF7754988B0A286127BFF5D60C4CBC877CAC4BF3BA02C07AD544C951C3CA2FC46B70219BC3DC"
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap19203,
        SpecificationExampleKeys.Aes192,
        "sec-192",
        CoseAlgorithmIdentifiers.HmacSha512,
        CoseAlgorithmIdentifiers.A192Kw,
        "DDDC08972DF9BE62855291A17A1B4CF7F44B35C1824229B8625961194BC0D06FACDFB04D99C91E3AE3467274F6467F21325594BAD797B9288EC90DDB16AEB2FC"
    )]
    [InlineData(
        CoseVectors.CoseWgAesWrap25603,
        SpecificationExampleKeys.Hmac256,
        "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
        CoseAlgorithmIdentifiers.HmacSha512,
        CoseAlgorithmIdentifiers.A256Kw,
        "DDDC08972DF9BE62855291A17A1B4CF7EA02A160193C28DD5088A862996DE2502C6C499BE6211E5CCEF2F21EF0F8DF69C5BE05EC8F1179D216F06D3155EC127E"
    )]
    public async Task EncodeMac_PublishedExample_ProducesThePublishedBytes(
        string message,
        string key,
        string keyId,
        int algorithm,
        int keyDistributionAlgorithm,
        string? contentKey
    )
    {
        var random = new QueueRandomSource();
        if (contentKey is not null)
            random.Enqueue(contentKey);
        await using var host = new CoseTestHost(randomSource: random);
        Assert.True(host.Algorithms.TryGet(algorithm, out var binding));
        Assert.True(host.Algorithms.TryGet(keyDistributionAlgorithm, out var keyDistribution));
        var recipient = new CoseRecipient(
            new CoseCredentials(
                SpecificationExampleKeys.Create(host, key, keyId),
                keyDistribution.Algorithm
            )
        );

        var encoded = host.Serializer.EncodeMac(
            Content,
            new CoseRecipients(binding.Algorithm, [recipient]),
            new CoseEncodingParameters()
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
        Assert.Equal(0, random.Remaining);
    }

    #endregion
}
