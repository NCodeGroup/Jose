// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;
using NCode.Jose.DPoP;

namespace NCode.Jose.Tests.DPoP;

/// <summary>
/// Tests the <see cref="DPoPProofLifetime"/> class.
/// </summary>
public class DPoPProofLifetimeTests
{
    /// <summary>
    /// The name of the caller's parameter that the tests pass, which no call site of the check uses.
    /// </summary>
    private const string ParamName = "request";

    /// <summary>
    /// Creates the proof validation parameters of a token request, with the given lifetime.
    /// </summary>
    /// <param name="lifetime">The lifetime the parameters carry.</param>
    /// <returns>The proof validation parameters.</returns>
    private static DPoPProofValidationParameters CreateParameters(TimeSpan lifetime) =>
        new()
        {
            HttpMethod = "POST",
            HttpUri = "https://op.test/token",
            AllowedAlgorithms = [AlgorithmCodes.DigitalSignature.EcdsaSha256],
            Lifetime = lifetime,
        };

    #region ThrowIfNegative Tests

    [Fact]
    public void ThrowIfNegative_WhenTheLifetimeIsNegative_ThrowsNamingTheCallersParameter()
    {
        var parameters = CreateParameters(TimeSpan.FromTicks(-1));

        var exception = Assert.Throws<ArgumentException>(() =>
            DPoPProofLifetime.ThrowIfNegative(parameters, ParamName)
        );

        Assert.Equal(ParamName, exception.ParamName);
        Assert.StartsWith("The DPoP proof lifetime must not be negative.", exception.Message);
    }

    [Fact]
    public void ThrowIfNegative_WhenTheLifetimeIsZero_DoesNotThrow()
    {
        var parameters = CreateParameters(TimeSpan.Zero);

        var exception = Record.Exception(() =>
            DPoPProofLifetime.ThrowIfNegative(parameters, ParamName)
        );

        Assert.Null(exception);
    }

    #endregion
}
