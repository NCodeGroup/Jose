// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.DPoP;
using NCode.Jwk;

namespace NCode.Jose.Tests.DPoP;

/// <summary>
/// Tests the <see cref="DPoPProofValidationResult"/> class.
/// </summary>
public class DPoPProofValidationResultTests
{
    /// <summary>
    /// Creates a validated proof for the tests to keep.
    /// </summary>
    /// <returns>The proof.</returns>
    private static DPoPProof CreateProof()
    {
        return new DPoPProof
        {
            Algorithm = "ES256",
            PublicKey = new JsonWebKey(
                JsonElement.Parse("""{"kty":"EC","crv":"P-256","x":"x","y":"y"}""")
            ),
            JwkThumbprint = "thumbprint",
            Jti = "jti-1",
            IssuedAt = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
        };
    }

    #region Success Tests

    [Fact]
    public void Success_WhenGivenAProof_IsValidAndKeepsIt()
    {
        var proof = CreateProof();

        var result = DPoPProofValidationResult.Success(proof);

        Assert.True(result.IsValid);
        Assert.Same(proof, result.Proof);
        Assert.Null(result.FailureCode);
        Assert.Null(result.FailureReason);
    }

    [Fact]
    public void Success_WhenTheProofIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            DPoPProofValidationResult.Success(null!)
        );

        Assert.Equal("proof", exception.ParamName);
    }

    #endregion

    #region Fail Tests

    [Fact]
    public void Fail_WhenGivenACodeAndAReason_IsInvalidAndKeepsThem()
    {
        var result = DPoPProofValidationResult.Fail(
            DPoPValidationFailureCodes.InvalidProof,
            "The DPoP proof is not a well-formed compact JWS."
        );

        Assert.False(result.IsValid);
        Assert.Equal("invalid_dpop_proof", result.FailureCode);
        Assert.Equal("The DPoP proof is not a well-formed compact JWS.", result.FailureReason);
        Assert.Null(result.Proof);
    }

    [Theory]
    [InlineData("", "A reason.", "failureCode")]
    [InlineData("invalid_dpop_proof", "", "failureReason")]
    public void Fail_WhenTheCodeOrTheReasonIsEmpty_ThrowsArgumentException(
        string failureCode,
        string failureReason,
        string paramName
    )
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            DPoPProofValidationResult.Fail(failureCode, failureReason)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    #endregion
}
