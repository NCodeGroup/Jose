// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

// See ADR-1641 decision 2, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class ClientAssertionProfileExtensionsTests
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";

    /// <summary>
    /// Creates validation parameters that state the one signature algorithm the tests use.
    /// </summary>
    /// <returns>The new <see cref="JwtValidationParameters"/>.</returns>
    private static JwtValidationParameters CreateParameters() =>
        new() { ValidSignatureAlgorithms = ["ES256"] };

    /// <summary>
    /// Finds the single <see cref="ClaimValueRequirement"/> of a claim.
    /// </summary>
    /// <param name="parameters">The parameters that hold the requirements.</param>
    /// <param name="claimName">The name of the claim the requirement checks.</param>
    /// <returns>The requirement.</returns>
    private static ClaimValueRequirement GetClaimValueRequirement(
        JwtValidationParameters parameters,
        string claimName
    ) =>
        Assert.Single(parameters.Requirements.OfType<ClaimValueRequirement>(), requirement =>
            requirement.ClaimName == claimName
        );

    #region ValidateClientAssertion Tests

    [Fact]
    public void ValidateClientAssertion_WhenCalled_AcceptsTheClientAuthenticationTypeOrAnUntypedToken()
    {
        var parameters = CreateParameters();

        parameters.ValidateClientAssertion(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal(
            [JoseTokenTypes.ClientAuthenticationJwt, JoseTokenTypes.Jwt],
            requirement.ValidTokenTypes
        );
        Assert.False(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateClientAssertion_WhenUntypedTokensAreNotAllowed_RequiresTheClientAuthenticationType()
    {
        var parameters = CreateParameters();

        parameters.ValidateClientAssertion(ClientId, ServerIssuer, static options =>
            options.AllowUntypedToken = false
        );

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.ClientAuthenticationJwt], requirement.ValidTokenTypes);
        Assert.True(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateClientAssertion_WhenCalled_RequiresAnExpirationWithinTenMinutes()
    {
        var parameters = CreateParameters();
        parameters.ClockSkew = TimeSpan.FromMinutes(1);

        parameters.ValidateClientAssertion(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.True(requirement.RequireExpirationTime);
        Assert.Equal(TimeSpan.FromMinutes(10), requirement.MaxLifetime);
        Assert.Equal(TimeSpan.FromMinutes(1), requirement.ClockSkew);
    }

    [Fact]
    public void ValidateClientAssertion_WhenTheMaximumLifetimeIsSet_CapturesIt()
    {
        var parameters = CreateParameters();

        parameters.ValidateClientAssertion(ClientId, ServerIssuer, static options =>
            options.MaxLifetime = TimeSpan.FromMinutes(2)
        );

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.Equal(TimeSpan.FromMinutes(2), requirement.MaxLifetime);
    }

    [Fact]
    public void ValidateClientAssertion_WhenCalled_RequiresTheClientAsIssuerAndSubject()
    {
        var parameters = CreateParameters();

        parameters.ValidateClientAssertion(ClientId, ServerIssuer);

        var issuer = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Iss);
        var subject = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Sub);
        Assert.Equal([ClientId], issuer.ValidValues);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, issuer.FailureCode);
        Assert.Equal([ClientId], subject.ValidValues);
        Assert.Equal("invalid_subject", subject.FailureCode);
    }

    [Fact]
    public void ValidateClientAssertion_WhenCalled_RequiresTheServerIssuerAsTheSoleAudience()
    {
        var parameters = CreateParameters();

        parameters.ValidateClientAssertion(ClientId, ServerIssuer);

        var audience = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Aud);
        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal([ServerIssuer], audience.ValidValues);
        Assert.Equal([ServerIssuer], trusted.TrustedAudiences);
    }

    [Fact]
    public void ValidateClientAssertion_WhenCalled_AddsNoReplayRequirement()
    {
        var parameters = CreateParameters();

        parameters.ValidateClientAssertion(ClientId, ServerIssuer);

        Assert.Empty(parameters.Requirements.OfType<TokenReplayRequirement>());
        Assert.Equal(7, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateClientAssertion_WhenCalled_ChangesNoKeyOrAlgorithm()
    {
        var parameters = CreateParameters();
        var algorithms = parameters.ValidSignatureAlgorithms;

        parameters.ValidateClientAssertion(ClientId, ServerIssuer);

        Assert.Same(algorithms, parameters.ValidSignatureAlgorithms);
        Assert.Null(parameters.ValidationKeys);
        Assert.Null(parameters.DecryptionKeys);
        Assert.Null(parameters.ResolveValidationKeysAsync);
    }

    [Theory]
    [InlineData("", ServerIssuer, "clientId")]
    [InlineData(ClientId, "", "authorizationServerIssuer")]
    public void ValidateClientAssertion_WhenTheClientIdOrServerIssuerIsEmpty_ThrowsArgumentException(
        string clientId,
        string authorizationServerIssuer,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateClientAssertion(clientId, authorizationServerIssuer)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateClientAssertion_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateClientAssertion(ClientId, ServerIssuer)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateClientAssertion_WhenTheOptionsActionIsNull_ThrowsArgumentNullException()
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateClientAssertion(ClientId, ServerIssuer, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void ValidateClientAssertion_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateClientAssertion(ClientId, ServerIssuer)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-60)]
    public void ValidateClientAssertion_WhenTheMaximumLifetimeIsNotPositive_ThrowsArgumentException(
        int seconds
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateClientAssertion(ClientId, ServerIssuer, options =>
                options.MaxLifetime = TimeSpan.FromSeconds(seconds)
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    #endregion
}
