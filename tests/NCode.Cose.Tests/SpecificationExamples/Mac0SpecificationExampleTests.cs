// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Mac0</c> against the examples the cose-wg Examples repository publishes: each example whose
/// algorithm the package implements verifies as published, each example that the package refuses fails with its
/// failure code, and since HMAC is deterministic, authenticating the published content again produces the published
/// bytes. The tests register HMAC 256/64, which <c>AddCoseLibrary()</c> leaves to the application.
/// </summary>
public sealed class Mac0SpecificationExampleTests
{
    /// <summary>
    /// Gets the content every example authenticates, <c>This is the content.</c>.
    /// </summary>
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Creates a test host that also registers HMAC 256/64.
    /// </summary>
    /// <returns>The test host.</returns>
    private static CoseTestHost CreateHost() =>
        new(extraAlgorithms: [CoseAlgorithms.HmacSha256Truncated64]);

    #region Verify Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgHmacEnc02,
        SpecificationExampleKeys.Hmac384,
        CoseAlgorithmIdentifiers.HmacSha384
    )]
    [InlineData(
        CoseVectors.CoseWgHmacEnc03,
        SpecificationExampleKeys.Hmac512,
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    [InlineData(
        CoseVectors.CoseWgHmacEnc05,
        SpecificationExampleKeys.Hmac256,
        CoseAlgorithmIdentifiers.HmacSha256Truncated64
    )]
    public async Task Verify_PublishedExample_ReturnsTheContent(
        string message,
        string key,
        int algorithm
    )
    {
        await using var host = CreateHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [algorithm],
            Keys = [SpecificationExampleKeys.Create(host, key, null)],
        };

        var verified = host.Serializer.Verify(CoseTestKeys.Hex(message), parameters);

        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Equal(algorithm, verified.Algorithm.Identifier);
    }

    [Theory]
    [InlineData(CoseVectors.CoseWgHmacEnc04, CoseFailureCodes.InvalidSignature)]
    [InlineData(CoseVectors.CoseWgMac0Fail03, CoseFailureCodes.AlgorithmNotPermitted)]
    [InlineData(CoseVectors.CoseWgMac0Fail04, CoseFailureCodes.UnsupportedAlgorithm)]
    [InlineData(CoseVectors.CoseWgMac0Fail06, CoseFailureCodes.InvalidSignature)]
    [InlineData(CoseVectors.CoseWgMac0Fail07, CoseFailureCodes.InvalidSignature)]
    [InlineData(CoseVectors.CoseWgMac0Pass01, CoseFailureCodes.UnprotectedAlgorithm)]
    [InlineData(CoseVectors.CoseWgMac0Pass02, CoseFailureCodes.UnprotectedAlgorithm)]
    [InlineData(CoseVectors.CoseWgMac0Pass03, CoseFailureCodes.UnprotectedAlgorithm)]
    public async Task Verify_RefusedExample_ThrowsItsFailureCode(string message, string failureCode)
    {
        await using var host = CreateHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.HmacSha256],
            Keys = [SpecificationExampleKeys.Create(host, SpecificationExampleKeys.Hmac256, null)],
            UntaggedMessageType = CoseMessageType.Mac0,
        };

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(CoseTestKeys.Hex(message), parameters)
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    #endregion

    #region EncodeMac0 Tests

    [Theory]
    [InlineData(
        CoseVectors.CoseWgHmacEnc02,
        SpecificationExampleKeys.Hmac384,
        CoseAlgorithmIdentifiers.HmacSha384
    )]
    [InlineData(
        CoseVectors.CoseWgHmacEnc03,
        SpecificationExampleKeys.Hmac512,
        CoseAlgorithmIdentifiers.HmacSha512
    )]
    [InlineData(
        CoseVectors.CoseWgHmacEnc05,
        SpecificationExampleKeys.Hmac256,
        CoseAlgorithmIdentifiers.HmacSha256Truncated64
    )]
    public async Task EncodeMac0_PublishedExample_ProducesThePublishedBytes(
        string message,
        string key,
        int algorithm
    )
    {
        await using var host = CreateHost();
        Assert.True(host.Algorithms.TryGet(algorithm, out var binding));
        var credentials = new CoseCredentials(
            SpecificationExampleKeys.Create(host, key, null),
            binding.Algorithm
        );

        var encoded = host.Serializer.EncodeMac0(
            Content,
            credentials,
            new CoseEncodingParameters()
        );

        Assert.Equal(
            message,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
    }

    #endregion
}
