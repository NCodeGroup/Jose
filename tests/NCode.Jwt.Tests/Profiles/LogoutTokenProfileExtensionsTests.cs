// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Profiles;

// See ADR-1641, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class LogoutTokenProfileExtensionsTests
{
    private const string Issuer = "https://server.example.com";
    private const string ClientId = "s6BhdRkqt3";

    /// <summary>
    /// Creates validation parameters that state the one signature algorithm the tests use.
    /// </summary>
    /// <returns>The new <see cref="JwtValidationParameters"/>.</returns>
    private static JwtValidationParameters CreateParameters() =>
        new() { ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.EcdsaSha256] };

    #region ValidateLogoutToken Tests

    [Fact]
    public void ValidateLogoutToken_WhenCalled_RequiresTheLogoutType()
    {
        var parameters = CreateParameters();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.LogoutJwt], requirement.ValidTokenTypes);
        Assert.True(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateLogoutToken_WhenUntypedTokensAreAllowed_AcceptsTheLogoutTypeOrAnUntypedToken()
    {
        var parameters = CreateParameters();

        parameters.ValidateLogoutToken(Issuer, ClientId, static options =>
            options.AllowUntypedToken = true
        );

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.LogoutJwt, JoseTokenTypes.Jwt], requirement.ValidTokenTypes);
        Assert.False(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateLogoutToken_WhenCalled_RequiresTheLogoutEvent()
    {
        var parameters = CreateParameters();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var events = Assert.Single(parameters.Requirements.OfType<SecurityEventsRequirement>());
        Assert.Equal<string>([SecurityEventTypes.BackChannelLogout], events.RequiredEventTypes);
    }

    [Fact]
    public void ValidateLogoutToken_WhenCalled_RequiresTheSubjectOrTheSession()
    {
        var parameters = CreateParameters();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var requirement = Assert.Single(
            parameters.Requirements.OfType<AnyRequiredClaimRequirement>()
        );
        Assert.Equal<string>(
            [JoseClaimNames.Payload.Sub, JoseClaimNames.Payload.Sid],
            requirement.ClaimNames
        );
        Assert.Equal(JsonValueKind.String, requirement.ValueKind);
    }

    [Fact]
    public void ValidateLogoutToken_WhenCalled_ProhibitsTheNonceAndRequiresTheTimes()
    {
        var parameters = CreateParameters();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var prohibited = Assert.Single(
            parameters.Requirements.OfType<ProhibitedClaimRequirement>()
        );
        var lifetime = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.Equal(JoseClaimNames.Payload.Nonce, prohibited.ClaimName);
        Assert.True(lifetime.RequireExpirationTime);
        Assert.True(lifetime.RequireIssuedAt);
        Assert.Equal(9, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateLogoutToken_WhenTrustedAudiencesAreSet_TrustsThemBesideTheClient()
    {
        var parameters = CreateParameters();

        parameters.ValidateLogoutToken(Issuer, ClientId, static options =>
            options.TrustedAudiences = ["https://other.example.com"]
        );

        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal<string>([ClientId, "https://other.example.com"], trusted.TrustedAudiences);
    }

    [Theory]
    [InlineData("", ClientId, "issuer")]
    [InlineData(Issuer, "", "clientId")]
    public void ValidateLogoutToken_WhenTheIssuerOrClientIdIsEmpty_ThrowsArgumentException(
        string issuer,
        string clientId,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateLogoutToken(issuer, clientId)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateLogoutToken_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateLogoutToken(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateLogoutToken_WhenTheOptionsActionIsNull_ThrowsArgumentNullException()
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateLogoutToken(Issuer, ClientId, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Fact]
    public void ValidateLogoutToken_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateLogoutToken(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateLogoutToken_WhenATrustedAudienceIsEmpty_ThrowsArgumentException()
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateLogoutToken(Issuer, ClientId, static options =>
                options.TrustedAudiences = [""]
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    #endregion
}
