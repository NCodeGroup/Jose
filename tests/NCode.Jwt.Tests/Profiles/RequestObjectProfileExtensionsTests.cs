// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Tests.Validation;
using NCode.Jwt.Validation;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1641, ADR-1643, ADR-1644, ADR-1645 and ADR-1646.
public sealed class RequestObjectProfileExtensionsTests
{
    private const string ClientId = "s6BhdRkqt3";
    private const string ServerIssuer = "https://server.example.com";

    /// <summary>
    /// Gets the time the fake clock of the validation reports.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the claims of a valid request object, the example of <c>RFC 9101</c> §4, for a test to change one of.
    /// </summary>
    /// <returns>The claims, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Iss] = ClientId,
            [JoseClaimNames.Payload.Aud] = ServerIssuer,
            [AuthorizationParameterNames.ResponseType] = "code id_token",
            [JoseClaimNames.Payload.ClientId] = ClientId,
            [AuthorizationParameterNames.RedirectUri] = "https://client.example.org/cb",
            [JoseClaimNames.Payload.Scope] = "openid",
            [AuthorizationParameterNames.State] = "af0ifjsldkj",
            [JoseClaimNames.Payload.Nonce] = "n-0S6_WzA2Mj",
            ["max_age"] = 86400,
        };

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
        var credentials = ProfileTestKeys.CreateSigningCredentials(
            provider,
            key,
            signatureAlgorithm
        );
        var encodingParameters = new JwtEncodingParameters
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = credentials,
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
            AlgorithmNames.DigitalSignature.HmacSha256,
            tokenType,
            claims,
            static _ => { },
            cancellationToken
        );

    /// <summary>
    /// Issues a token and validates it with the request object profile, which allows only <c>HS256</c>.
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
        Action<ValidateRequestObjectOptions> configureOptions,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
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
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateRequestObject(ClientId, ServerIssuer, configureOptions);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    /// <summary>
    /// Creates an unsigned request object: a token whose <c>alg</c> header is <c>none</c> and whose signature is empty.
    /// </summary>
    /// <returns>The compact token, <c>{header}.{payload}.</c>.</returns>
    private static string CreateUnsignedToken()
    {
        const string headerJson = """{"alg":"none","typ":"oauth-authz-req+jwt"}""";
        const string payloadJson =
            $$"""{"iss":"{{ClientId}}","aud":"{{ServerIssuer}}","client_id":"{{ClientId}}","response_type":"code"}""";
        var header = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(headerJson),
            BinaryTextFormat.Base64UrlStrict
        );
        var payload = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(payloadJson),
            BinaryTextFormat.Base64UrlStrict
        );
        return $"{header}.{payload}.";
    }

    /// <summary>
    /// Validates an unsigned request object under the request object profile, with the given signature algorithms.
    /// </summary>
    /// <param name="signatureAlgorithms">The signature algorithms the validation allows.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> ValidateUnsignedAsync(
        IReadOnlyCollection<string> signatureAlgorithms,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = ProfileTestKeys.CreateSigningKey(provider);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = signatureAlgorithms,
        }
            .UseValidationKeys([key])
            .ValidateRequestObject(ClientId, ServerIssuer);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(CreateUnsignedToken(), validationParameters, cancellationToken);
    }

    #region ValidateRequestObject Tests

    [Fact]
    public void ValidateRequestObject_WhenCalled_RequiresTheAuthorizationRequestType()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.AuthorizationRequestJwt], requirement.ValidTokenTypes);
        Assert.True(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateRequestObject_WhenUntypedTokensAreAllowed_AcceptsTheTypeOrAnUntypedToken()
    {
        var parameters = ProfileTestParameters.Create();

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
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var issuer = ProfileTestParameters.GetClaimValueRequirement(
            parameters,
            JoseClaimNames.Payload.Iss
        );
        var clientId = ProfileTestParameters.GetClaimValueRequirement(
            parameters,
            JoseClaimNames.Payload.ClientId
        );
        Assert.Equal([ClientId], issuer.ValidValues);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, issuer.FailureCode);
        Assert.Equal([ClientId], clientId.ValidValues);
        Assert.Equal(JwtValidationFailureCodes.InvalidClientId, clientId.FailureCode);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_RequiresTheServerIssuerAsTheSoleAudience()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var audience = ProfileTestParameters.GetClaimValueRequirement(
            parameters,
            JoseClaimNames.Payload.Aud
        );
        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal([ServerIssuer], audience.ValidValues);
        Assert.Equal([ServerIssuer], trusted.TrustedAudiences);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_RequiresNoExpirationAndNoMaximumLifetime()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.False(requirement.RequireExpirationTime);
        Assert.Null(requirement.MaxLifetime);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_CapturesTheClockSkew()
    {
        var parameters = ProfileTestParameters.Create();
        parameters.ClockSkew = TimeSpan.FromMinutes(1);

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.Equal(TimeSpan.FromMinutes(1), requirement.ClockSkew);
    }

    [Fact]
    public void ValidateRequestObject_WhenTheMaximumLifetimeIsSet_CapturesIt()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateRequestObject(ClientId, ServerIssuer, static options =>
            options.MaxLifetime = TimeSpan.FromMinutes(10)
        );

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.Equal(TimeSpan.FromMinutes(10), requirement.MaxLifetime);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_ProhibitsTheRequestAndRequestUriClaims()
    {
        var parameters = ProfileTestParameters.Create();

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
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        Assert.Empty(parameters.Requirements.OfType<TokenReplayRequirement>());
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_AddsEightRequirements()
    {
        var parameters = ProfileTestParameters.Create();

        parameters.ValidateRequestObject(ClientId, ServerIssuer);

        Assert.Equal(8, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateRequestObject_WhenCalled_ChangesNoKeyOrAlgorithm()
    {
        var parameters = ProfileTestParameters.Create();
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
        var parameters = ProfileTestParameters.Create();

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
        var parameters = ProfileTestParameters.Create();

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
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateRequestObject(ClientId, ServerIssuer, null!)
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(null, ServerIssuer, "clientId")]
    [InlineData(ClientId, null, "authorizationServerIssuer")]
    public void ValidateRequestObject_WhenTheOptionsAreGivenAndTheClientIdOrServerIssuerIsNull_ThrowsArgumentNullException(
        string? clientId,
        string? authorizationServerIssuer,
        string paramName
    )
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateRequestObject(clientId!, authorizationServerIssuer!, static _ => { })
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateRequestObject_WhenTheOptionsAreGivenAndTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateRequestObject(ClientId, ServerIssuer, static _ => { })
        );

        Assert.Equal("parameters", exception.ParamName);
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
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateRequestObject(ClientId, ServerIssuer, options =>
                options.MaxLifetime = TimeSpan.FromSeconds(seconds)
            )
        );

        Assert.Equal("configureOptions", exception.ParamName);
    }

    [Theory]
    [InlineData(JoseTokenTypes.AuthorizationRequestJwt)]
    [InlineData("application/" + JoseTokenTypes.AuthorizationRequestJwt)]
    public async Task ValidateRequestObject_WhenTheTypeIsTheAuthorizationRequestType_IsValid(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData(JoseTokenTypes.Jwt)]
    [InlineData(JoseTokenTypes.AccessTokenJwt)]
    public async Task ValidateRequestObject_WhenTheTypeIsAbsentOrAnother_FailsWithInvalidTokenType(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData(JoseTokenTypes.Jwt)]
    [InlineData("application/jwt")]
    public async Task ValidateRequestObject_WhenUntypedTokensAreAllowedAndTheTypeIsAbsentOrJwt_IsValid(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(
            AlgorithmNames.DigitalSignature.HmacSha256,
            tokenType,
            CreateClaims(),
            static options => options.AllowUntypedToken = true,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenUntypedTokensAreAllowedAndTheTypeIsAnotherKind_FailsWithInvalidTokenType()
    {
        var result = await IssueAndValidateAsync(
            AlgorithmNames.DigitalSignature.HmacSha256,
            JoseTokenTypes.AccessTokenJwt,
            CreateClaims(),
            static options => options.AllowUntypedToken = true,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheIssuerIsAnotherClient_FailsWithInvalidIssuer()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iss] = "other-client";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenThereIsNoIssuer_FailsWithInvalidIssuer()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Iss);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheClientIdIsAnotherClient_FailsWithInvalidClientId()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.ClientId] = "other-client";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClientId, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenThereIsNoClientId_FailsWithInvalidClientId()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.ClientId);

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClientId, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheAudienceIsAnotherServer_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = "https://other.example.com";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheAudienceNamesAnotherServerToo_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = new[] { ServerIssuer, "https://other.example.com" };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheAudienceIsAnArrayOfTheServerIssuerAlone_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = new[] { ServerIssuer };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData(AuthorizationParameterNames.Request)]
    [InlineData(AuthorizationParameterNames.RequestUri)]
    public async Task ValidateRequestObject_WhenTheRequestObjectHoldsARequestParameter_FailsWithProhibitedClaim(
        string parameterName
    )
    {
        var claims = CreateClaims();
        claims[parameterName] = "https://client.example.org/request.jwt";

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.ProhibitedClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheRequestObjectHasExpired_FailsWithExpired()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iat] = UtcNow.AddMinutes(-20).ToUnixTimeSeconds();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(-10).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.Expired, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheLifetimeIsTheMaximum_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iat] = UtcNow.ToUnixTimeSeconds();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(10).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            AlgorithmNames.DigitalSignature.HmacSha256,
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            static options => options.MaxLifetime = TimeSpan.FromMinutes(10),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheLifetimeIsOneSecondPastTheMaximum_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iat] = UtcNow.ToUnixTimeSeconds();
        claims[JoseClaimNames.Payload.Exp] = UtcNow
            .AddMinutes(10)
            .AddSeconds(1)
            .ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync(
            AlgorithmNames.DigitalSignature.HmacSha256,
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            static options => options.MaxLifetime = TimeSpan.FromMinutes(10),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenAMaximumLifetimeIsSetAndThereIsNoExpiration_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();

        var result = await IssueAndValidateAsync(
            AlgorithmNames.DigitalSignature.HmacSha256,
            JoseTokenTypes.AuthorizationRequestJwt,
            claims,
            static options => options.MaxLifetime = TimeSpan.FromMinutes(10),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheRequestObjectIsUnsigned_FailsWithAlgorithmNotPermitted()
    {
        var result = await ValidateUnsignedAsync(
            [AlgorithmNames.DigitalSignature.HmacSha256],
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheRequestObjectIsUnsignedAndNoneIsListed_FailsWithAlgorithmNotPermitted()
    {
        var result = await ValidateUnsignedAsync(
            [AlgorithmNames.DigitalSignature.HmacSha256, AlgorithmNames.DigitalSignature.None],
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    [Fact]
    public async Task ValidateRequestObject_WhenTheAlgorithmIsNotListed_FailsWithAlgorithmNotPermitted()
    {
        var result = await IssueAndValidateAsync(
            AlgorithmNames.DigitalSignature.HmacSha384,
            JoseTokenTypes.AuthorizationRequestJwt,
            CreateClaims(),
            static _ => { },
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    #endregion
}
