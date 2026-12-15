// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class SecurityEventTokenProfileExtensionsTests
{
    private const string Issuer = "https://idp.example.com/";
    private const string Audience = "https://receiver.example.com/";
    private const string EventType =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";

    /// <summary>
    /// Gets the time the fake clock of the validation reports.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the claims of a valid security event token, for a test to change one of.
    /// </summary>
    /// <returns>The claims, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Iss] = Issuer,
            [JoseClaimNames.Payload.Aud] = Audience,
            [JoseClaimNames.Payload.Iat] = UtcNow.ToUnixTimeSeconds(),
            [JoseClaimNames.Payload.Jti] = "756E69717565206964656E746966696572",
            [JoseClaimNames.Payload.Events] = new Dictionary<string, object>
            {
                [EventType] = new Dictionary<string, object> { ["reason"] = "hijacking" },
            },
        };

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
    /// Issues a token signed with <c>HS256</c> and validates it with the security event token profile, which allows
    /// only <c>HS256</c>.
    /// </summary>
    /// <param name="tokenType">The <c>typ</c> header to write, or empty to write none.</param>
    /// <param name="claims">The payload claims.</param>
    /// <param name="configureOptions">The action that sets the options of the profile.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        Action<ValidateSecurityEventTokenOptions> configureOptions,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider, key);
        var encodingParameters = new JwtEncodingParameters
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = credentials,
            ExtraPayloadClaims = claims,
        };
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(encodingParameters, cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateSecurityEventToken(Issuer, Audience, configureOptions);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region ValidateSecurityEventToken Tests

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_RequiresTheSecurityEventType()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.SecurityEventJwt], requirement.ValidTokenTypes);
        Assert.True(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_RequiresAnIssuedAtButNoExpiration()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.False(requirement.RequireExpirationTime);
        Assert.True(requirement.RequireIssuedAt);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_RequiresEventsOfAnyType()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        var events = Assert.Single(parameters.Requirements.OfType<SecurityEventsRequirement>());
        Assert.Empty(events.RequiredEventTypes);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_ProhibitsTheNonce()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        var prohibited = Assert.Single(
            parameters.Requirements.OfType<ProhibitedClaimRequirement>()
        );
        Assert.Equal(JoseClaimNames.Payload.Nonce, prohibited.ClaimName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenCalled_AddsNoReplayRequirement()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateSecurityEventToken(Issuer, Audience);

        Assert.Empty(parameters.Requirements.OfType<TokenReplayRequirement>());
        Assert.Equal(7, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenRequiredEventTypesAreSet_CapturesThem()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateSecurityEventToken(Issuer, Audience, static options =>
            options.RequiredEventTypes = [EventType]
        );

        var events = Assert.Single(parameters.Requirements.OfType<SecurityEventsRequirement>());
        Assert.Equal<string>([EventType], events.RequiredEventTypes);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenTheRequiredEventTypesEmptyAfterOneRead_RequiresTheTypesOfThatRead()
    {
        var parameters = ProfileTestParameters.Create();
        var eventTypes = new EmptiedAfterOneReadCollection(EventType);

        parameters.ValidateSecurityEventToken(Issuer, Audience, options =>
            options.RequiredEventTypes = eventTypes
        );

        var events = Assert.Single(parameters.Requirements.OfType<SecurityEventsRequirement>());
        Assert.Equal([EventType], events.RequiredEventTypes);
    }

    [Theory]
    [InlineData("", Audience, "issuer")]
    [InlineData(Issuer, "", "audience")]
    public void ValidateSecurityEventToken_WhenTheIssuerOrAudienceIsEmpty_ThrowsArgumentException(
        string issuer,
        string audience,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateSecurityEventToken(issuer, audience)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, Audience, "issuer")]
    [InlineData(Issuer, null, "audience")]
    public void ValidateSecurityEventToken_WhenTheIssuerOrAudienceIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? audience,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateSecurityEventToken(issuer!, audience!)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenTheOptionsActionIsNull_ThrowsArgumentNullException()
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(null, Audience, "issuer")]
    [InlineData(Issuer, null, "audience")]
    public void ValidateSecurityEventToken_WhenTheOptionsAreGivenAndTheIssuerOrAudienceIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? audience,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateSecurityEventToken(issuer!, audience!, static _ => { })
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenTheOptionsAreGivenAndTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience, static _ => { })
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateSecurityEventToken_WhenARequiredEventTypeIsEmpty_ThrowsArgumentException()
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateSecurityEventToken(Issuer, Audience, static options =>
                options.RequiredEventTypes = [""]
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData("secevent+jwt")]
    [InlineData("application/secevent+jwt")]
    public async Task ValidateSecurityEventToken_WhenTheTypeIsAccepted_IsValid(string tokenType)
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheTokenExpiresInTheFuture_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(5).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("JWT")]
    [InlineData("logout+jwt")]
    public async Task ValidateSecurityEventToken_WhenTheTypeIsNotTheSecurityEventType_FailsWithInvalidTokenType(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheIssuerIsAnother_FailsWithInvalidIssuer()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iss] = "https://other.example.com/";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheAudienceIsMissing_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Aud);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheIssuedAtIsMissing_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Iat);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheTokenHasExpired_FailsWithExpired()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iat] = UtcNow.AddMinutes(-20).ToUnixTimeSeconds();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(-10).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.Expired, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheTokenIdIsMissing_FailsWithMissingRequiredClaim()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Jti);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheEventsAreMissing_FailsWithInvalidEvents()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Events);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheEventsAreEmpty_FailsWithInvalidEvents()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Events] = new Dictionary<string, object>();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenAnEventIsAString_FailsWithInvalidEvents()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Events] = new Dictionary<string, object>
        {
            [EventType] = "hijacking",
        };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenARequiredEventIsAbsent_FailsWithInvalidEvents()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            CreateClaims(),
            static options => options.RequiredEventTypes = ["urn:example:event:other"],
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidEvents, result.FailureCode);
    }

    [Fact]
    public async Task ValidateSecurityEventToken_WhenTheTokenCarriesANonce_FailsWithProhibitedClaim()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Nonce] = "n-0S6_WzA2Mj";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.SecurityEventJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.ProhibitedClaim, result.FailureCode);
    }

    #endregion
}
