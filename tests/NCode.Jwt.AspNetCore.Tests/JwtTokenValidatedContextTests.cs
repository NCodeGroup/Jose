// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace NCode.Jwt.AspNetCore.Tests;

public class JwtTokenValidatedContextTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCreated_KeepsTheValidationResult()
    {
        var scheme = new AuthenticationScheme(
            JwtAuthenticationDefaults.AuthenticationScheme,
            displayName: null,
            typeof(PolicySchemeHandler)
        );
        var result = TestValidationResult.CreateRefused();

        var context = new JwtTokenValidatedContext(
            new DefaultHttpContext(),
            scheme,
            new JwtAuthenticationOptions(),
            result
        );

        Assert.Same(result, context.ValidationResult);
    }

    #endregion
}
