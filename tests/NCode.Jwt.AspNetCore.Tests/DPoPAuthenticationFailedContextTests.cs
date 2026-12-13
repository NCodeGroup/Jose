// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using NCode.Jose.DPoP;

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPAuthenticationFailedContextTests
{
    private static AuthenticationScheme Scheme { get; } =
        new(
            DPoPAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCreated_KeepsBothResults()
    {
        var result = TestValidationResult.CreateRefused();
        var proofResult = TestValidationResult.CreateRefusedProof();

        var context = new DPoPAuthenticationFailedContext(
            new DefaultHttpContext(),
            Scheme,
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
    public void Constructor_WhenCreated_KeepsTheFailureCode()
    {
        var context = new DPoPAuthenticationFailedContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            DPoPValidationFailureCodes.InvalidProof
        );

        Assert.Equal(DPoPValidationFailureCodes.InvalidProof, context.FailureCode);
    }

    [Fact]
    public void Constructor_WhenNoResultIsSet_HasNoResults()
    {
        var context = new DPoPAuthenticationFailedContext(
            new DefaultHttpContext(),
            Scheme,
            new DPoPAuthenticationOptions(),
            DPoPValidationFailureCodes.InvalidProof
        );

        Assert.Null(context.ValidationResult);
        Assert.Null(context.ProofValidationResult);
    }

    #endregion
}
