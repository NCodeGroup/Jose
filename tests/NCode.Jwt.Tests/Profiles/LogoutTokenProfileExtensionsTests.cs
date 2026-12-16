// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class LogoutTokenProfileExtensionsTests
{
    private const string Issuer = "https://server.example.com";
    private const string ClientId = "s6BhdRkqt3";

    /// <summary>
    /// Gets the time the fake clock of the validation reports.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the claims of a valid logout token, those of the example of <c>OpenID Connect Back-Channel Logout
    /// 1.0</c> §2.4, for a test to change one of.
    /// </summary>
    /// <returns>The claims, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Iss] = Issuer,
            [JoseClaimNames.Payload.Sub] = "248289761001",
            [JoseClaimNames.Payload.Aud] = ClientId,
            [JoseClaimNames.Payload.Iat] = UtcNow.ToUnixTimeSeconds(),
            [JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(2).ToUnixTimeSeconds(),
            [JoseClaimNames.Payload.Jti] = "bWJq",
            [JoseClaimNames.Payload.Sid] = "08a5019c-17e1-4977-8f42-65a12843ea02",
            [JoseClaimNames.Payload.Events] = new Dictionary<string, object>
            {
                [SecurityEventTypes.BackChannelLogout] = new Dictionary<string, object>(),
            },
        };

    /// <summary>
    /// Encodes and signs a token with <c>HS256</c> that carries exactly the given claims.
    /// </summary>
    /// <param name="provider">The provider that holds the JWT issuer and the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="tokenType">The <c>typ</c> header to write, or empty to write none.</param>
    /// <param name="claims">The payload claims.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact token.</returns>
    private static async ValueTask<string> IssueAsync(
        ServiceProvider provider,
        SecretKey key,
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    )
    {
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var encodingParameters = new JwtIssuanceParameters
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = credentials,
            ExtraPayloadClaims = claims,
        };

        return await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(encodingParameters, cancellationToken);
    }

    /// <summary>
    /// Issues a token signed with <c>HS256</c> and validates it with the default options.
    /// </summary>
    /// <param name="tokenType">The <c>typ</c> header to write, or empty to write none.</param>
    /// <param name="claims">The payload claims.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    ) => IssueAndValidateAsync(tokenType, claims, static _ => { }, cancellationToken);

    /// <summary>
    /// Issues a token and validates it with the logout token profile, which allows only <c>HS256</c>.
    /// </summary>
    /// <param name="tokenType">The <c>typ</c> header to write, or empty to write none.</param>
    /// <param name="claims">The payload claims.</param>
    /// <param name="configureOptions">The action that sets the options of the profile.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        Action<ValidateLogoutTokenOptions> configureOptions,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var token = await IssueAsync(provider, key, tokenType, claims, cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateLogoutToken(Issuer, ClientId, configureOptions);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region ValidateLogoutToken Tests

    [Fact]
    public void ValidateLogoutToken_WhenCalled_RequiresTheLogoutType()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.LogoutJwt], requirement.ValidTokenTypes);
        Assert.True(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateLogoutToken_WhenUntypedTokensAreAllowed_AcceptsTheLogoutTypeOrAnUntypedToken()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateLogoutToken(Issuer, ClientId, static options =>
            options.AllowUntypedToken = true
        );

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.True(
            requirement.ValidTokenTypes.SetEquals([JoseTokenTypes.LogoutJwt, JoseTokenTypes.Jwt]),
            "The requirement accepts other types than the logout type and JWT."
        );
        Assert.False(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateLogoutToken_WhenCalled_RequiresTheLogoutEvent()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var events = Assert.Single(parameters.Requirements.OfType<SecurityEventsRequirement>());
        Assert.Equal<string>([SecurityEventTypes.BackChannelLogout], events.RequiredEventTypes);
    }

    [Fact]
    public void ValidateLogoutToken_WhenCalled_RequiresTheSubjectOrTheSession()
    {
        var parameters = ProfileTestParameters.Create();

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
    public void ValidateLogoutToken_WhenCalled_ProhibitsTheNonce()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var prohibited = Assert.Single(
            parameters.Requirements.OfType<ProhibitedClaimRequirement>()
        );
        Assert.Equal(JoseClaimNames.Payload.Nonce, prohibited.ClaimName);
    }

    [Fact]
    public void ValidateLogoutToken_WhenCalled_RequiresAnIssuedAtAndAnExpiration()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        var lifetime = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.True(lifetime.RequireExpirationTime);
        Assert.True(lifetime.RequireIssuedAt);
    }

    [Fact]
    public void ValidateLogoutToken_WhenCalled_AddsNoReplayRequirement()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateLogoutToken(Issuer, ClientId);

        Assert.Empty(parameters.Requirements.OfType<TokenReplayRequirement>());
        Assert.Equal(9, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateLogoutToken_WhenTrustedAudiencesAreSet_TrustsThemBesideTheClient()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateLogoutToken(Issuer, ClientId, static options =>
            options.TrustedAudiences = ["https://other.example.com"]
        );

        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal<string>([ClientId, "https://other.example.com"], trusted.TrustedAudiences);
    }

    [Fact]
    public void ValidateLogoutToken_WhenTheTrustedAudiencesEmptyAfterOneRead_TrustsTheAudiencesOfThatRead()
    {
        const string otherAudience = "https://other.example.com";
        var parameters = ProfileTestParameters.Create();
        var audiences = new EmptiedAfterOneReadCollection(otherAudience);

        parameters.ValidateLogoutToken(Issuer, ClientId, options =>
            options.TrustedAudiences = audiences
        );

        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal([ClientId, otherAudience], trusted.TrustedAudiences);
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
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateLogoutToken(issuer, clientId)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, ClientId, "issuer")]
    [InlineData(Issuer, null, "clientId")]
    public void ValidateLogoutToken_WhenTheIssuerOrClientIdIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? clientId,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateLogoutToken(issuer!, clientId!)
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
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateLogoutToken(Issuer, ClientId, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(null, ClientId, "issuer")]
    [InlineData(Issuer, null, "clientId")]
    public void ValidateLogoutToken_WhenTheOptionsAreGivenAndTheIssuerOrClientIdIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? clientId,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateLogoutToken(issuer!, clientId!, static _ => { })
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateLogoutToken_WhenTheOptionsAreGivenAndTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateLogoutToken(Issuer, ClientId, static _ => { })
        );

        Assert.Equal("parameters", exception.ParamName);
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
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateLogoutToken(Issuer, ClientId, static options =>
                options.TrustedAudiences = [""]
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData("logout+jwt")]
    [InlineData("application/logout+jwt")]
    public async Task ValidateLogoutToken_WhenTheTypeIsAccepted_IsValid(string tokenType)
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("JWT")]
    [InlineData("secevent+jwt")]
    public async Task ValidateLogoutToken_WhenTheTypeIsNotTheLogoutType_FailsWithInvalidTokenType(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("JWT")]
    public async Task ValidateLogoutToken_WhenUntypedTokensAreAllowedAndTheTokenIsUntyped_IsValid(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(
            tokenType,
            CreateClaims(),
            static options => options.AllowUntypedToken = true,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheTokenCarriesANonce_FailsWithProhibitedClaim()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Nonce] = "n-0S6_WzA2Mj";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.ProhibitedClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheTokenHasNeitherSubjectNorSession_FailsWithMissingRequiredClaim()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Sub);
        claims.Remove(JoseClaimNames.Payload.Sid);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Sid)]
    public async Task ValidateLogoutToken_WhenOnlyOneOfTheSubjectAndTheSessionIsPresent_IsValid(
        string removedClaim
    )
    {
        var claims = CreateClaims();
        claims.Remove(removedClaim);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheSessionIsANumber_FailsWithInvalidClaim()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Sid] = 42;

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheTokenHoldsAnotherEventOnly_FailsWithInvalidEvents()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Events] = new Dictionary<string, object>
        {
            ["urn:example:event:other"] = new Dictionary<string, object>(),
        };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, result.FailureCode);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheEventsAreMissing_FailsWithInvalidEvents()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Events);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, result.FailureCode);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheExpirationIsMissing_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Exp);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheAudienceHoldsAnUntrustedAudience_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = new[] { ClientId, "https://other.example.com" };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheAudienceHoldsATrustedAudience_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = new[] { ClientId, "https://other.example.com" };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.LogoutJwt,
            claims,
            static options => options.TrustedAudiences = ["https://other.example.com"],
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateLogoutToken_WhenTheCallerAddsTheReplayRequirement_RefusesTheSecondPresentation()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var token = await IssueAsync(
            provider,
            key,
            JoseTokenTypes.LogoutJwt,
            CreateClaims(),
            CancellationToken.None
        );
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateLogoutToken(Issuer, ClientId)
            .ValidateTokenReplay();
        var validator = provider.GetRequiredService<IJwtValidator>();

        var first = await validator.ValidateAsync(
            token,
            validationParameters,
            CancellationToken.None
        );
        var second = await validator.ValidateAsync(
            token,
            validationParameters,
            CancellationToken.None
        );

        Assert.True(first.IsValid, first.Exception?.Message);
        Assert.Equal(JwtValidationFailureCodes.TokenReplayed, second.FailureCode);
    }

    #endregion
}
