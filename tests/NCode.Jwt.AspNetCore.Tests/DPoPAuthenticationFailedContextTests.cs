// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using NCode.Jose.DPoP;

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPAuthenticationFailedContextTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCreated_KeepsBothResults()
    {
        var scheme = new AuthenticationScheme(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );
        var result = TestValidationResult.CreateRefused();
        var proofResult = DPoPRequestValidationResult.Fail(
            DPoPValidationFailureCodes.InvalidProof,
            "The proof is refused.",
            null
        );

        var context = new DPoPAuthenticationFailedContext(
            new DefaultHttpContext(),
            scheme,
            new DPoPAuthenticationOptions(),
            DPoPValidationFailureCodes.InvalidProof
        )
        {
            ValidationResult = result,
            ProofValidationResult = proofResult,
        };

        Assert.Same(result, context.ValidationResult);
        Assert.Same(proofResult, context.ProofValidationResult);
    }

    [Fact]
    public void Constructor_WhenCreated_KeepsTheFailureCodeAndNoResult()
    {
        var scheme = new AuthenticationScheme(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );

        var context = new DPoPAuthenticationFailedContext(
            new DefaultHttpContext(),
            scheme,
            new DPoPAuthenticationOptions(),
            "invalid_dpop_proof"
        );

        Assert.Equal("invalid_dpop_proof", context.FailureCode);
        Assert.Null(context.ValidationResult);
        Assert.Null(context.ProofValidationResult);
    }

    #endregion
}
