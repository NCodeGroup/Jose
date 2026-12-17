// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Sign</c> with X.509 certificate headers against the examples the cose-wg Examples repository
/// publishes: each example whose <c>kid</c> is a byte string verifies as published with the public key its certificates
/// hold, and each example whose <c>kid</c> is text fails with <c>invalid_header</c>.
/// </summary>
public sealed class X509SpecificationExampleTests
{
    /// <summary>
    /// Gets the content every example signs, <c>This is the content.</c>.
    /// </summary>
    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Verifies a published message with the key <c>Alice Lovelace</c>, created without a key identifier.
    /// </summary>
    /// <param name="host">The test host.</param>
    /// <param name="message">The published message, in hexadecimal.</param>
    /// <returns>The verified message.</returns>
    private static CoseVerifiedMessage Verify(CoseTestHost host, string message) =>
        host.Serializer.Verify(
            CoseTestKeys.Hex(message),
            new CoseVerificationParameters
            {
                ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
                Keys =
                [
                    SpecificationExampleKeys.Create(host, SpecificationExampleKeys.Alice, null),
                ],
            }
        );

    #region Verify Tests

    [Theory]
    [InlineData(CoseVectors.CoseWgX509Signed03)]
    [InlineData(CoseVectors.CoseWgX509Signed04)]
    [InlineData(CoseVectors.CoseWgX509Signed05)]
    public async Task Verify_PublishedExample_ReturnsTheContent(string message)
    {
        await using var host = new CoseTestHost();

        var verified = Verify(host, message);

        Assert.Equal(Content, verified.Content.ToArray());
    }

    [Theory]
    [InlineData(CoseVectors.CoseWgX509Signed01)]
    [InlineData(CoseVectors.CoseWgX509Signed02)]
    public async Task Verify_TextKeyIdExample_ThrowsInvalidHeader(string message)
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() => Verify(host, message));

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    #endregion
}
