// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore.Tests;

public class DPoPTokenValidatedContextTests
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
        var proofResult = TestValidationResult.CreateRefusedProof();

        var context = new DPoPTokenValidatedContext(
            new DefaultHttpContext(),
            scheme,
            new DPoPAuthenticationOptions(),
            result,
            proofResult
        );

        Assert.Same(result, context.ValidationResult);
        Assert.Same(proofResult, context.ProofValidationResult);
    }

    #endregion
}
