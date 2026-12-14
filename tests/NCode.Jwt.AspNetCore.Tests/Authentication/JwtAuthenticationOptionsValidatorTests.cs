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

    /// <summary>
    /// Creates a requirement of the named type that carries a clock skew.
    /// </summary>
    /// <param name="requirementName">The name of the requirement's type.</param>
    /// <param name="clockSkew">The clock skew the requirement carries.</param>
    /// <returns>The requirement.</returns>
    private static IJwtValidationRequirement CreateRequirement(
        string requirementName,
        TimeSpan clockSkew
    ) =>
        requirementName switch
        {
            nameof(TokenLifetimeRequirement) => new TokenLifetimeRequirement(true, clockSkew),
            nameof(CertificateLifetimeRequirement) => new CertificateLifetimeRequirement(clockSkew),
            nameof(AuthenticationTimeRequirement) => new AuthenticationTimeRequirement(
                TimeSpan.FromMinutes(5),
                clockSkew
            ),
            _ => throw new ArgumentOutOfRangeException(
                nameof(requirementName),
                requirementName,
                null
            ),
        };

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

    [Fact]
    public void Validate_WhenTheClockSkewIsNegative_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ClockSkew = TimeSpan.FromTicks(-1);

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            "The JWT authentication scheme 'Bearer' states a ClockSkew of -00:00:00.0000001: set ValidationParameters.ClockSkew to zero or more.",
            failure
        );
    }

    [Theory]
    [InlineData(nameof(TokenLifetimeRequirement))]
    [InlineData(nameof(CertificateLifetimeRequirement))]
    [InlineData(nameof(AuthenticationTimeRequirement))]
    public void Validate_WhenARequirementsClockSkewIsNegative_FailsNamingIt(string requirementName)
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(requirementName, TimeSpan.FromTicks(-1))
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The JWT authentication scheme 'Bearer' states a {requirementName} whose ClockSkew is -00:00:00.0000001: set its ClockSkew to zero or more.",
            failure
        );
    }

    [Fact]
    public void Validate_WhenEveryClockSkewIsZero_Succeeds()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.ClockSkew = TimeSpan.Zero;
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(nameof(TokenLifetimeRequirement), TimeSpan.Zero)
        );
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(nameof(CertificateLifetimeRequirement), TimeSpan.Zero)
        );
        options.ValidationParameters.Requirements.Add(
            CreateRequirement(nameof(AuthenticationTimeRequirement), TimeSpan.Zero)
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenTheMaxAgeIsNegative_FailsNamingIt()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            new AuthenticationTimeRequirement(TimeSpan.FromTicks(-1), TimeSpan.Zero)
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            "The JWT authentication scheme 'Bearer' states an AuthenticationTimeRequirement whose MaxAge is -00:00:00.0000001: set its MaxAge to zero or more.",
            failure
        );
    }

    [Theory]
    [InlineData(0L, "00:00:00")]
    [InlineData(-1L, "-00:00:00.0000001")]
    public void Validate_WhenTheMaxLifetimeIsNotPositive_FailsNamingIt(long ticks, string shown)
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            new TokenLifetimeRequirement(true, TimeSpan.Zero)
            {
                MaxLifetime = TimeSpan.FromTicks(ticks),
            }
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.NotNull(result.Failures);
        var failure = Assert.Single(result.Failures);
        Assert.Equal(
            $"The JWT authentication scheme 'Bearer' states a TokenLifetimeRequirement whose MaxLifetime is {shown}: set it to more than zero, or leave it unset.",
            failure
        );
    }

    [Fact]
    public void Validate_WhenTheMaxAgeIsZeroAndTheMaxLifetimeIsPositive_Succeeds()
    {
        var options = CreateStatedOptions();
        options.ValidationParameters.Requirements.Add(
            new AuthenticationTimeRequirement(TimeSpan.Zero, TimeSpan.Zero)
        );
        options.ValidationParameters.Requirements.Add(
            new TokenLifetimeRequirement(true, TimeSpan.Zero)
            {
                MaxLifetime = TimeSpan.FromTicks(1),
            }
        );

        var result = new JwtAuthenticationOptionsValidator().Validate("Bearer", options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WhenARequirementTypeHasAClockSkew_ChecksIt()
    {
        var types = typeof(IJwtValidationRequirement)
            .Assembly.GetExportedTypes()
            .Where(type =>
                typeof(IJwtValidationRequirement).IsAssignableFrom(type)
                && type.GetProperty(nameof(TokenLifetimeRequirement.ClockSkew))?.PropertyType
                    == typeof(TimeSpan)
            )
            .Select(type => type.Name)
            .Order(StringComparer.Ordinal);

        // The validator names these three; a requirement type with a ClockSkew added later fails here until it does.
        Assert.Equal(
            [
                nameof(AuthenticationTimeRequirement),
                nameof(CertificateLifetimeRequirement),
                nameof(TokenLifetimeRequirement),
            ],
            types
        );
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
