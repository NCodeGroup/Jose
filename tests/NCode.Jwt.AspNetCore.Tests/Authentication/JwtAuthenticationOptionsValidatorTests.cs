// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.AspNetCore.Authentication;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Tests.Authentication;

public class JwtAuthenticationOptionsValidatorTests
{
    private static JwtAuthenticationOptions CreateStatedOptions()
    {
        var options = new JwtAuthenticationOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
        options.ValidationParameters.ValidateIssuer("https://issuer.example");
        options.ValidationParameters.ValidateAudience("https://api.example");
        options.ValidationParameters.ValidateTokenLifeTime();
        return options;
    }

    #region Validate Tests

    [Fact]
    public void Validate_WhenThePolicyIsStated_Succeeds()
    {
        var options = CreateStatedOptions();

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenNothingIsStated_FailsForEachMissingPart()
    {
        var options = new JwtAuthenticationOptions();

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.True(result.Failed);
        Assert.Equal(4, result.Failures.Count());
        Assert.All(result.Failures, failure =>
            Assert.StartsWith("The JWT authentication scheme 'Bearer' states no ", failure)
        );
    }

    [Fact]
    public void Validate_WhenNoSignatureAlgorithms_FailsNamingThem()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = null;

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidSignatureAlgorithms", failure);
    }

    [Fact]
    public void Validate_WhenTheSignatureAlgorithmsAreEmpty_FailsNamingThem()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ValidSignatureAlgorithms = [];

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidSignatureAlgorithms", failure);
    }

    [Fact]
    public void Validate_WhenNoTokenLifetime_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r => r is TokenLifetimeRequirement);

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateTokenLifeTime()", failure);
    }

    [Fact]
    public void Validate_WhenTheLifetimeDoesNotRequireAnExpirationTime_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r => r is TokenLifetimeRequirement);
        options.ValidationParameters.ValidateTokenLifeTime(o => o.RequireExpirationTime = false);

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateTokenLifeTime()", failure);
    }

    [Fact]
    public void Validate_WhenNoIssuer_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "iss" }
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateIssuer", failure);
    }

    [Fact]
    public void Validate_WhenTheIssuerIsAHeaderClaim_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "iss" }
        );
        options.ValidationParameters.ValidateClaim(
            "iss",
            usePayload: false,
            allowCollection: false,
            ["https://issuer.example"]
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateIssuer", failure);
    }

    [Fact]
    public void Validate_WhenNoAudience_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.RemoveAll(r =>
            r is ClaimValueRequirement { ClaimName: "aud" }
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Contains("ValidateAudience", failure);
    }

    #endregion

    #region AddPolicyFailures Tests

    [Fact]
    public void AddPolicyFailures_WhenNothingIsStated_NamesTheSchemeKindInEachFailure()
    {
        var failures = new List<string>();

        JwtAuthenticationOptionsValidator.AddPolicyFailures(
            "DPoP",
            "Api",
            new JwtValidationParameters(),
            failures
        );

        Assert.Equal(4, failures.Count);
        Assert.All(failures, failure =>
            Assert.StartsWith("The DPoP authentication scheme 'Api' states no ", failure)
        );
    }

    #endregion
}
