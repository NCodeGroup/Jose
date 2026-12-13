// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.DPoP;
using NCode.Jwk;

namespace NCode.Jose.Tests.DPoP;

/// <summary>
/// Tests the <see cref="DPoPRequestValidationResult"/> class.
/// </summary>
public class DPoPRequestValidationResultTests
{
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
    public void Success_WhenGivenAProofAndANonce_IsValidAndKeepsThem()
    {
        var proof = CreateProof();

        var result = DPoPRequestValidationResult.Success(proof, "n-2");

        Assert.True(result.IsValid);
        Assert.Same(proof, result.Proof);
        Assert.Equal("n-2", result.Nonce);
        Assert.Null(result.FailureCode);
        Assert.Null(result.FailureReason);
        Assert.Null(result.Exception);
    }

    #endregion

    #region Fail Tests

    [Fact]
    public void Fail_WhenGivenACodeAReasonAndANonce_IsInvalidAndKeepsThem()
    {
        var result = DPoPRequestValidationResult.Fail(
            DPoPValidationFailureCodes.UseNonce,
            "The nonce is required.",
            "n-1"
        );

        Assert.False(result.IsValid);
        Assert.Equal("use_dpop_nonce", result.FailureCode);
        Assert.Equal("The nonce is required.", result.FailureReason);
        Assert.Equal("n-1", result.Nonce);
        Assert.Null(result.Proof);
        Assert.Null(result.Exception);
    }

    [Fact]
    public void Fail_WhenGivenAnException_KeepsIt()
    {
        var exception = new InvalidOperationException("The cache is down.");

        var result = DPoPRequestValidationResult.Fail(
            DPoPValidationFailureCodes.ReplayCacheUnavailable,
            "The replay cache cannot answer.",
            null,
            exception
        );

        Assert.False(result.IsValid);
        Assert.Equal("replay_cache_unavailable", result.FailureCode);
        Assert.Equal("The replay cache cannot answer.", result.FailureReason);
        Assert.Same(exception, result.Exception);
        Assert.Null(result.Nonce);
        Assert.Null(result.Proof);
    }

    [Fact]
    public void Fail_WhenTheCodeIsEmpty_Throws()
    {
        Assert.Throws<ArgumentException>(() =>
            DPoPRequestValidationResult.Fail("", "A reason.", null)
        );
    }

    #endregion
}
