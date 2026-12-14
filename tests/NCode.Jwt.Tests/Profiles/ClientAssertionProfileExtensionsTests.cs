// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Profiles;

// See ADR-1641 decision 2, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class ClientAssertionProfileExtensionsTests
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";
    private const string TokenEndpoint = "https://server.example.com/token";

    /// <summary>
    /// Gets the time the fake clock of the validation reports.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the claims of a valid client assertion, for a test to change one of.
    /// </summary>
    /// <returns>The claims, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Iss] = ClientId,
            [JoseClaimNames.Payload.Sub] = ClientId,
            [JoseClaimNames.Payload.Aud] = ServerIssuer,
            [JoseClaimNames.Payload.Jti] = "dbe39bf3a3ba4238",
            [JoseClaimNames.Payload.Iat] = UtcNow.ToUnixTimeSeconds(),
            [JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(1).ToUnixTimeSeconds(),
        };

    /// <summary>
    /// Creates an HMAC key of 64 random bytes.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory.</param>
    /// <returns>The new key.</returns>
    private static SecretKey CreateKey(ServiceProvider provider) =>
        provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(64)
            );

    /// <summary>
    /// Encodes and signs a token that carries exactly the given claims.
    /// </summary>
    /// <param name="provider">The provider that holds the encoder and the algorithms.</param>
    /// <param name="key">The key to sign with.</param>
    /// <param name="signatureAlgorithm">The signature algorithm to sign with.</param>
    /// <param name="tokenType">The <c>typ</c> header to write, or empty to write none.</param>
    /// <param name="claims">The payload claims.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The compact token.</returns>
    private static async ValueTask<string> IssueAsync(
        ServiceProvider provider,
        SecretKey key,
        string signatureAlgorithm,
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    )
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm(signatureAlgorithm, out var algorithm));
        var encodingParameters = new JwtEncodingParameters
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = new JoseSigningCredentials(key, algorithm),
            ExtraPayloadClaims = claims,
        };

        return await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(encodingParameters, cancellationToken);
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
    ) =>
        IssueAndValidateAsync(
            AlgorithmCodes.DigitalSignature.HmacSha256,
            tokenType,
            claims,
            static _ => { },
            cancellationToken
        );

    /// <summary>
    /// Issues a token and validates it with the client assertion profile, which allows only <c>HS256</c>.
    /// </summary>
    /// <param name="signatureAlgorithm">The signature algorithm to sign with.</param>
    /// <param name="tokenType">The <c>typ</c> header to write, or empty to write none.</param>
    /// <param name="claims">The payload claims.</param>
    /// <param name="configureOptions">The action that sets the options of the profile.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string signatureAlgorithm,
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        Action<ValidateClientAssertionOptions> configureOptions,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = CreateKey(provider);
        var token = await IssueAsync(
            provider,
            key,
            signatureAlgorithm,
            tokenType,
            claims,
            cancellationToken
        );
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateClientAssertion(ClientId, ServerIssuer, configureOptions);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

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

    #region ValidateClientAssertion Tests

    [Fact]
    public void ValidateClientAssertion_WhenCalled_AcceptsTheClientAuthenticationTypeOrAnUntypedToken()
    {
        var parameters = CreateParameters();

        parameters.ValidateClientAssertion(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.True(
            requirement.ValidTokenTypes.SetEquals([
                JoseTokenTypes.ClientAuthenticationJwt,
                JoseTokenTypes.Jwt,
            ]),
            "The requirement accepts other types than the client authentication type and JWT."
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
        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, subject.FailureCode);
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

    [Theory]
    [InlineData(null, ServerIssuer, "clientId")]
    [InlineData(ClientId, null, "authorizationServerIssuer")]
    public void ValidateClientAssertion_WhenTheClientIdOrServerIssuerIsNull_ThrowsArgumentNullException(
        string? clientId,
        string? authorizationServerIssuer,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateClientAssertion(clientId!, authorizationServerIssuer!)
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

    [Theory]
    [InlineData("client-authentication+jwt")]
    [InlineData("application/client-authentication+jwt")]
    [InlineData("JWT")]
    [InlineData("")]
    public async Task ValidateClientAssertion_WhenTheTypeIsAcceptedOrAbsent_IsValid(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheAudienceIsAnArrayOfTheServerIssuerAlone_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = new[] { ServerIssuer };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("JWT")]
    public async Task ValidateClientAssertion_WhenUntypedTokensAreNotAllowedAndTheAssertionIsUntyped_FailsWithInvalidTokenType(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(
            AlgorithmCodes.DigitalSignature.HmacSha256,
            tokenType,
            CreateClaims(),
            static options => options.AllowUntypedToken = false,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheTypeIsAnotherKind_FailsWithInvalidTokenType()
    {
        var result = await IssueAndValidateAsync("at+jwt", CreateClaims(), CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheIssuerIsAnotherClient_FailsWithInvalidIssuer()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iss] = "other-client";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheSubjectDiffersFromTheIssuer_FailsWithInvalidSubject()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Sub] = "other-client";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheSubjectIsMissing_FailsWithInvalidSubject()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Sub);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidSubject, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheAudienceIsTheTokenEndpoint_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = TokenEndpoint;

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheAudienceHoldsTheTokenEndpointBesideTheServerIssuer_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = new[] { ServerIssuer, TokenEndpoint };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheLifetimeIsTheMaximum_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(10).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheLifetimeIsOneSecondPastTheMaximum_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Exp] = UtcNow
            .AddMinutes(10)
            .AddSeconds(1)
            .ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheLifetimeIsARaisedMaximum_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(15).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            AlgorithmCodes.DigitalSignature.HmacSha256,
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            static options => options.MaxLifetime = TimeSpan.FromMinutes(15),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheLifetimeIsOneSecondPastARaisedMaximum_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Exp] = UtcNow
            .AddMinutes(15)
            .AddSeconds(1)
            .ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            AlgorithmCodes.DigitalSignature.HmacSha256,
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            static options => options.MaxLifetime = TimeSpan.FromMinutes(15),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenThereIsNoIssuedAtAndTheExpirationIsPastTheMaximum_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Iat);
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(20).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheExpirationIsMissing_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Exp);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheAssertionHasExpired_FailsWithExpired()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iat] = UtcNow.AddMinutes(-20).ToUnixTimeSeconds();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(-10).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.Expired, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheTokenIdIsMissing_FailsWithMissingRequiredClaim()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Jti);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheTokenIdIsEmpty_FailsWithMissingRequiredClaim()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Jti] = "";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheTokenIdIsNotAString_FailsWithInvalidClaim()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Jti] = 42;

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.ClientAuthenticationJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheAlgorithmIsNotListed_FailsWithAlgorithmNotPermitted()
    {
        var result = await IssueAndValidateAsync(
            AlgorithmCodes.DigitalSignature.HmacSha384,
            JoseTokenTypes.ClientAuthenticationJwt,
            CreateClaims(),
            static _ => { },
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    [Fact]
    public async Task ValidateClientAssertion_WhenTheCallerAddsTheReplayRequirement_RefusesTheSecondPresentation()
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = CreateKey(provider);
        var token = await IssueAsync(
            provider,
            key,
            AlgorithmCodes.DigitalSignature.HmacSha256,
            JoseTokenTypes.ClientAuthenticationJwt,
            CreateClaims(),
            CancellationToken.None
        );
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateClientAssertion(ClientId, ServerIssuer)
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
