// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Sign</c> against the examples RFC 9052 Appendix C and the cose-wg Examples repository publish: each
/// example whose algorithm the package implements verifies as published with the key of each of its signatures, each
/// example that the package refuses fails with its failure code, and since EdDSA is deterministic, signing the
/// published content again produces the published bytes.
/// </summary>
public sealed class SignSpecificationExampleTests
{
    /// <summary>
    /// Gets the content every example signs, <c>This is the content.</c>.
    /// </summary>
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Verifies a published message with one of its keys.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="message">The published message, in hexadecimal.</param>
    /// <param name="key">The name of the example key, one of the constants of
    /// <see cref="SpecificationExampleKeys"/>.</param>
    /// <param name="keyId">The key identifier the message names.</param>
    /// <param name="algorithm">The one algorithm the verification permits.</param>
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
                Keys = [SpecificationExampleKeys.Create(host, key, keyId)],
            }
        );

    #region Verify Tests

    [Theory]
    [InlineData(
        CoseVectors.Rfc9052C11Sign,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256
    )]
    [InlineData(
        CoseVectors.Rfc9052C12MultipleSigners,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256
    )]
    [InlineData(
        CoseVectors.Rfc9052C12MultipleSigners,
        SpecificationExampleKeys.P521,
        "bilbo.baggins@hobbiton.example",
        CoseAlgorithmIdentifiers.Es512
    )]
    [InlineData(
        CoseVectors.CoseWgEcdsa02,
        SpecificationExampleKeys.P384,
        "P384",
        CoseAlgorithmIdentifiers.Es384
    )]
    [InlineData(
        CoseVectors.CoseWgEcdsa03,
        SpecificationExampleKeys.P521,
        "bilbo.baggins@hobbiton.example",
        CoseAlgorithmIdentifiers.Es512
    )]
    [InlineData(
        CoseVectors.CoseWgEddsa02,
        SpecificationExampleKeys.Ed448,
        "ed448",
        CoseAlgorithmIdentifiers.EdDsa
    )]
    [InlineData(
        CoseVectors.CoseWgRsaPss02,
        SpecificationExampleKeys.Rsa,
        "meriadoc.brandybuck@rsa.example",
        CoseAlgorithmIdentifiers.Ps384
    )]
    [InlineData(
        CoseVectors.CoseWgRsaPss03,
        SpecificationExampleKeys.Rsa,
        "meriadoc.brandybuck@rsa.example",
        CoseAlgorithmIdentifiers.Ps512
    )]
    [InlineData(
        CoseVectors.CoseWgSignPass01,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256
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

    [Fact]
    public async Task Verify_ExternalAadExample_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [SpecificationExampleKeys.Create(host, SpecificationExampleKeys.P256, "11")],
            ExternalAad = CoseTestKeys.Hex(CoseVectors.V2ExternalAad),
        };

        var verified = host.Serializer.Verify(
            CoseTestKeys.Hex(CoseVectors.CoseWgSignPass02),
            parameters
        );

        Assert.Equal(Content, verified.Content.ToArray());
    }

    [Fact]
    public async Task Verify_UntaggedExample_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [SpecificationExampleKeys.Create(host, SpecificationExampleKeys.P256, "11")],
            UntaggedMessageType = CoseMessageType.Sign,
        };

        var verified = host.Serializer.Verify(
            CoseTestKeys.Hex(CoseVectors.CoseWgSignPass03),
            parameters
        );

        Assert.Equal(Content, verified.Content.ToArray());
    }

    [Fact]
    public async Task Verify_CriticalHeaderUnderstood_ReturnsTheContent()
    {
        await using var host = new CoseTestHost();
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [SpecificationExampleKeys.Create(host, SpecificationExampleKeys.P256, "11")],
            UnderstoodCriticalHeaders = ["reserved"],
        };

        var verified = host.Serializer.Verify(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C13Criticality),
            parameters
        );

        Assert.Equal(Content, verified.Content.ToArray());
    }

    [Fact]
    public async Task Verify_CriticalHeaderNotUnderstood_ThrowsCriticalHeaderNotUnderstood()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            Verify(
                host,
                CoseVectors.Rfc9052C13Criticality,
                SpecificationExampleKeys.P256,
                "11",
                CoseAlgorithmIdentifiers.Es256
            )
        );

        Assert.Equal(CoseFailureCodes.CriticalHeaderNotUnderstood, exception.FailureCode);
    }

    [Theory]
    [InlineData(
        CoseVectors.CoseWgEcdsa04,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es512,
        CoseFailureCodes.KeyNotFound
    )]
    [InlineData(
        CoseVectors.CoseWgSignFail01,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.UnsupportedMessageType
    )]
    [InlineData(
        CoseVectors.CoseWgSignFail02,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.InvalidSignature
    )]
    [InlineData(
        CoseVectors.CoseWgSignFail03,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.AlgorithmNotPermitted
    )]
    [InlineData(
        CoseVectors.CoseWgSignFail04,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.UnsupportedAlgorithm
    )]
    [InlineData(
        CoseVectors.CoseWgSignFail06,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.InvalidSignature
    )]
    [InlineData(
        CoseVectors.CoseWgSignFail07,
        SpecificationExampleKeys.P256,
        "11",
        CoseAlgorithmIdentifiers.Es256,
        CoseFailureCodes.InvalidSignature
    )]
    public async Task Verify_RefusedExample_ThrowsItsFailureCode(
        string message,
        string key,
        string keyId,
        int algorithm,
        string failureCode
    )
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            Verify(host, message, key, keyId, algorithm)
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    #endregion

    #region EncodeSignAsync Tests

    [Fact]
    public async Task EncodeSignAsync_Ed448Example_ProducesThePublishedBytes()
    {
        await using var host = new CoseTestHost();
        var key = SpecificationExampleKeys.Create(host, SpecificationExampleKeys.Ed448, "ed448");

        var encoded = await host.Serializer.EncodeSignAsync(
            Content,
            [new CoseSigner(new CoseCredentials(key, CoseAlgorithms.EdDsa))],
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        Assert.Equal(
            CoseVectors.CoseWgEddsa02,
            BinaryTextEncoding.EncodeToString(encoded, BinaryTextFormat.HexUpper)
        );
    }

    #endregion
}
