// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

// See ADR-1641, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class RequestObjectProfileExtensionsTests
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";

    /// <summary>
    /// Creates validation parameters that state the one signature algorithm the tests use.
    /// </summary>
    /// <returns>The new <see cref="JwtValidationParameters"/>.</returns>
    private static JwtValidationParameters CreateParameters() =>
        new() { ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.EcdsaSha256] };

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

    #region ValidateRequestObject Tests

    [Fact]
    public void ValidateRequestObject_WhenCalled_RequiresTheAuthorizationRequestType()
    {
        var parameters = CreateParameters();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.AuthorizationRequestJwt], requirement.ValidTokenTypes);
        Assert.True(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateRequestObject_WhenUntypedTokensAreAllowed_AcceptsTheTypeOrAnUntypedToken()
    {
        var parameters = CreateParameters();

        parameters.ValidateRequestObject(ClientId, ServerIssuer, static options =>
            options.AllowUntypedToken = true
        );

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal(
            [JoseTokenTypes.AuthorizationRequestJwt, JoseTokenTypes.Jwt],
            requirement.ValidTokenTypes
        );
        Assert.False(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_RequiresTheClientAsIssuerAndClientId()
    {
        var parameters = CreateParameters();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var issuer = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Iss);
        var clientId = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.ClientId);
        Assert.Equal([ClientId], issuer.ValidValues);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, issuer.FailureCode);
        Assert.Equal([ClientId], clientId.ValidValues);
        Assert.Equal(JwtValidationFailureCodes.InvalidClientId, clientId.FailureCode);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_RequiresTheServerIssuerAsTheSoleAudience()
    {
        var parameters = CreateParameters();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var audience = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Aud);
        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal([ServerIssuer], audience.ValidValues);
        Assert.Equal([ServerIssuer], trusted.TrustedAudiences);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_RequiresNoExpirationAndNoMaximumLifetime()
    {
        var parameters = CreateParameters();
        parameters.ClockSkew = TimeSpan.FromMinutes(1);

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.False(requirement.RequireExpirationTime);
        Assert.Null(requirement.MaxLifetime);
        Assert.Equal(TimeSpan.FromMinutes(1), requirement.ClockSkew);
    }

    [Fact]
    public void ValidateRequestObject_WhenTheMaximumLifetimeIsSet_CapturesIt()
    {
        var parameters = CreateParameters();

        parameters.ValidateRequestObject(ClientId, ServerIssuer, static options =>
            options.MaxLifetime = TimeSpan.FromMinutes(10)
        );

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.Equal(TimeSpan.FromMinutes(10), requirement.MaxLifetime);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_ProhibitsTheRequestAndRequestUriClaims()
    {
        var parameters = CreateParameters();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var prohibited = parameters.Requirements.OfType<ProhibitedClaimRequirement>();
        Assert.Equal(
            [AuthorizationParameterNames.Request, AuthorizationParameterNames.RequestUri],
            prohibited.Select(requirement => requirement.ClaimName)
        );
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_AddsNoReplayRequirement()
    {
        var parameters = CreateParameters();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        Assert.Empty(parameters.Requirements.OfType<TokenReplayRequirement>());
        Assert.Equal(8, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_ChangesNoKeyOrAlgorithm()
    {
        var parameters = CreateParameters();
        var algorithms = parameters.ValidSignatureAlgorithms;

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        Assert.Same(algorithms, parameters.ValidSignatureAlgorithms);
        Assert.Null(parameters.ValidationKeys);
        Assert.Null(parameters.DecryptionKeys);
        Assert.Null(parameters.ResolveValidationKeysAsync);
    }

    [Theory]
    [InlineData("", ServerIssuer, "clientId")]
    [InlineData(ClientId, "", "authorizationServerIssuer")]
    public void ValidateRequestObject_WhenTheClientIdOrServerIssuerIsEmpty_ThrowsArgumentException(
        string clientId,
        string authorizationServerIssuer,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateRequestObject(clientId, authorizationServerIssuer)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, ServerIssuer, "clientId")]
    [InlineData(ClientId, null, "authorizationServerIssuer")]
    public void ValidateRequestObject_WhenTheClientIdOrServerIssuerIsNull_ThrowsArgumentNullException(
        string? clientId,
        string? authorizationServerIssuer,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateRequestObject(clientId!, authorizationServerIssuer!)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateRequestObject_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateRequestObject(ClientId, ServerIssuer)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateRequestObject_WhenTheOptionsActionIsNull_ThrowsArgumentNullException()
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateRequestObject(ClientId, ServerIssuer, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void ValidateRequestObject_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateRequestObject(ClientId, ServerIssuer)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-60)]
    public void ValidateRequestObject_WhenTheMaximumLifetimeIsNotPositive_ThrowsArgumentException(
        int seconds
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateRequestObject(ClientId, ServerIssuer, options =>
                options.MaxLifetime = TimeSpan.FromSeconds(seconds)
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    #endregion
}
