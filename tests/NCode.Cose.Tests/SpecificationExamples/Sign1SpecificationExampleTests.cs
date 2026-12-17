// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Sign1</c> against the examples RFC 9052 Appendix C and the cose-wg Examples repository publish: each
/// example whose algorithm the package implements verifies as published, each example that the package refuses fails
/// with its failure code, and since EdDSA is deterministic, signing the published content again produces the published
/// bytes.
/// </summary>
public sealed class Sign1SpecificationExampleTests
{
    /// <summary>
    /// Gets the content every example signs, <c>This is the content.</c>.
    /// </summary>
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    #region Verify Tests

    [Theory]
    [InlineData(
        CoseVectors.Rfc9052C21Sign1,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256
    )]
    [InlineData(
        CoseVectors.CoseWgEcdsaSig01,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256
    )]
    [InlineData(
        CoseVectors.CoseWgEcdsaSig02,
        SpecificationExampleKeys.P384,
        "P384",
        CoseAlgorithmIdentifiers.Es384
    )]
    [InlineData(
        CoseVectors.CoseWgEcdsaSig03,
        SpecificationExampleKeys.P521,
        "bilbo.baggins@hobbiton.example",
        CoseAlgorithmIdentifiers.Es512
    )]
    [InlineData(
        CoseVectors.CoseWgEddsaSig02,
        SpecificationExampleKeys.Ed448,
        "ed448",
        CoseAlgorithmIdentifiers.EdDsa
    )]
    public async Task Verify_PublishedExample_ReturnsTheContent(
        string message,
        string key,
        string keyId,
        int algorithm
    )
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [algorithm],
            Keys = [SpecificationExampleKeys.Create(host, key, keyId)],
        };

        var verified = host.Serializer.Verify(CoseTestKeys.Hex(message), parameters);

        Assert.Equal(Content, verified.Content.ToArray());
        Assert.Equal(algorithm, verified.Algorithm.Identifier);
    }

    [Theory]
    [InlineData(
        CoseVectors.CoseWgEcdsaSig04,
        CoseAlgorithmIdentifiers.Es512,
        CoseFailureCodes.KeyNotFound
    )]
    [InlineData(
        CoseVectors.CoseWgSign1Fail04,
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.UnsupportedAlgorithm
    )]
    [InlineData(
        CoseVectors.CoseWgSign1Fail07,
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.InvalidSignature
    )]
    public async Task Verify_RefusedExample_ThrowsItsFailureCode(
        string message,
        int algorithm,
        string failureCode
    )
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [algorithm],
            Keys = [SpecificationExampleKeys.Create(host, SpecificationExampleKeys.P256, "11")],
        };

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(CoseTestKeys.Hex(message), parameters)
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    #endregion

    #region EncodeSign1Async Tests

    [Fact]
    public async Task EncodeSign1Async_Ed448Example_ProducesThePublishedBytes()
    {
        await using var host = new CoseTestHost();
        var key = SpecificationExampleKeys.Create(host, SpecificationExampleKeys.Ed448, "ed448");

        var encoded = await host.Serializer.EncodeSign1Async(
            Content,
            new CoseCredentials(key, CoseAlgorithms.EdDsa),
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        Assert.Equal(
            CoseVectors.CoseWgEddsaSig02,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
    }

    #endregion
}
