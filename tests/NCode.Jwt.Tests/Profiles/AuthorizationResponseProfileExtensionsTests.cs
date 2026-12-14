// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Profiles;

// See ADR-1641, ADR-1643, ADR-1644 and ADR-1645.
public sealed class AuthorizationResponseProfileExtensionsTests
{
    private const string Issuer = "https://accounts.example.com";
    private const string ClientId = "s6BhdRkqt3";

    /// <summary>
    /// Gets the time the fake clock of the validation reports.
    /// </summary>
    private static DateTimeOffset UtcNow => ValidationContexts.UtcNow;

    /// <summary>
    /// Creates the claims of a valid authorization response, the example of JARM §2.1.1 with an <c>exp</c> five
    /// minutes on, for a test to change one of.
    /// </summary>
    /// <returns>The claims, in an ordinal dictionary.</returns>
    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            [JoseClaimNames.Payload.Iss] = Issuer,
            [JoseClaimNames.Payload.Aud] = ClientId,
            [JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
            [AuthorizationParameterNames.Code] = "PyyFaux2o7Q0YfXBU32jhw.5FXSQpvr8akv9CeRDSd0QA",
            [AuthorizationParameterNames.State] = "S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw",
        };

    /// <summary>
    /// Issues a token signed with <c>HS256</c> and validates it with the authorization response profile.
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
            cancellationToken
        );

    /// <summary>
    /// Issues a token and validates it with the authorization response profile, which allows only <c>HS256</c>.
    /// </summary>
    /// <param name="signatureAlgorithm">The signature algorithm to sign with.</param>
    /// <param name="tokenType">The <c>typ</c> header to write, or empty to write none.</param>
    /// <param name="claims">The payload claims.</param>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string signatureAlgorithm,
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(64)
            );
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm(signatureAlgorithm, out var algorithm));
        var encodingParameters = new JwtEncodingParameters
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = new JoseSigningCredentials(key, algorithm),
            ExtraPayloadClaims = claims,
        };
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(encodingParameters, cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = [AlgorithmCodes.DigitalSignature.HmacSha256],
        }
            .UseValidationKeys([key])
            .ValidateAuthorizationResponse(Issuer, ClientId);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    /// <summary>
    /// Validates an unsigned authorization response, a token whose <c>alg</c> header is <c>none</c> and whose
    /// signature is empty, with <c>none</c> listed beside <c>HS256</c>.
    /// </summary>
    /// <param name="cancellationToken">The token to cancel the operation.</param>
    /// <returns>The validation result.</returns>
    private static async ValueTask<JwtValidationResult> ValidateUnsignedAsync(
        CancellationToken cancellationToken
    )
    {
        var expires = UtcNow.AddMinutes(5).ToUnixTimeSeconds();
        var headerJson = """{"alg":"none"}""";
        var payloadJson =
            $$"""{"iss":"https://accounts.example.com","aud":"s6BhdRkqt3","exp":{{expires}},"code":"abc"}""";
        var header = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(headerJson),
            BinaryTextFormat.Base64UrlStrict
        );
        var payload = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(payloadJson),
            BinaryTextFormat.Base64UrlStrict
        );

        await using var provider = ValidationContexts.CreateProvider();
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(64)
            );
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms =
            [
                AlgorithmCodes.DigitalSignature.HmacSha256,
                AlgorithmCodes.DigitalSignature.None,
            ],
        }
            .UseValidationKeys([key])
            .ValidateAuthorizationResponse(Issuer, ClientId);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync($"{header}.{payload}.", validationParameters, cancellationToken);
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

    #region ValidateAuthorizationResponse Tests

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_AcceptsAnUntypedTokenOrTheJwtType()
    {
        var parameters = CreateParameters();

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.Jwt], requirement.ValidTokenTypes);
        Assert.False(requirement.RequireTokenType);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_RequiresTheServerAsIssuer()
    {
        var parameters = CreateParameters();

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var issuer = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Iss);
        Assert.Equal([Issuer], issuer.ValidValues);
        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, issuer.FailureCode);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_RequiresTheClientAsTheSoleAudience()
    {
        var parameters = CreateParameters();

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var audience = GetClaimValueRequirement(parameters, JoseClaimNames.Payload.Aud);
        var trusted = Assert.Single(parameters.Requirements.OfType<TrustedAudienceRequirement>());
        Assert.Equal([ClientId], audience.ValidValues);
        Assert.Equal([ClientId], trusted.TrustedAudiences);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_RequiresAnExpirationWithNoMaximumLifetime()
    {
        var parameters = CreateParameters();
        parameters.ClockSkew = TimeSpan.FromMinutes(1);

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.True(requirement.RequireExpirationTime);
        Assert.Null(requirement.MaxLifetime);
        Assert.Equal(TimeSpan.FromMinutes(1), requirement.ClockSkew);
        Assert.Equal(5, parameters.Requirements.Count);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenCalled_ChangesNoKeyOrAlgorithm()
    {
        var parameters = CreateParameters();
        var algorithms = parameters.ValidSignatureAlgorithms;

        parameters.ValidateAuthorizationResponse(Issuer, ClientId);

        Assert.Same(algorithms, parameters.ValidSignatureAlgorithms);
        Assert.Null(parameters.ValidationKeys);
        Assert.Null(parameters.DecryptionKeys);
        Assert.Null(parameters.ResolveValidationKeysAsync);
    }

    [Theory]
    [InlineData("", ClientId, "issuer")]
    [InlineData(Issuer, "", "clientId")]
    public void ValidateAuthorizationResponse_WhenTheIssuerOrClientIdIsEmpty_ThrowsArgumentException(
        string issuer,
        string clientId,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAuthorizationResponse(issuer, clientId)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Theory]
    [InlineData(null, ClientId, "issuer")]
    [InlineData(Issuer, null, "clientId")]
    public void ValidateAuthorizationResponse_WhenTheIssuerOrClientIdIsNull_ThrowsArgumentNullException(
        string? issuer,
        string? clientId,
        string paramName
    )
    {
        var parameters = CreateParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAuthorizationResponse(issuer!, clientId!)
        );

        Assert.Equal(paramName, exception.ParamName);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAuthorizationResponse(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateAuthorizationResponse_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAuthorizationResponse(Issuer, ClientId)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Theory]
    [InlineData("")]
    [InlineData(JoseTokenTypes.Jwt)]
    public async Task ValidateAuthorizationResponse_WhenTheTypeIsAbsentOrJwt_IsValid(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Theory]
    [InlineData(JoseTokenTypes.AccessTokenJwt)]
    [InlineData(JoseTokenTypes.AuthorizationRequestJwt)]
    public async Task ValidateAuthorizationResponse_WhenTheTypeIsAnotherKind_FailsWithInvalidTokenType(
        string tokenType
    )
    {
        var result = await IssueAndValidateAsync(tokenType, CreateClaims(), CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheResponseIsAnError_IsValid()
    {
        var claims = CreateClaims();
        claims.Remove(AuthorizationParameterNames.Code);
        claims[AuthorizationParameterNames.Error] = "access_denied";

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheIssuerIsAnotherServer_FailsWithInvalidIssuer()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Iss] = "https://attacker.example.com";

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenThereIsNoIssuer_FailsWithInvalidIssuer()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Iss);

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheAudienceIsAnotherClient_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = "other-client";

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheAudienceNamesAnotherClientToo_FailsWithInvalidAudience()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Aud] = new[] { ClientId, "other-client" };

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheExpirationIsMissing_FailsWithInvalidLifetime()
    {
        var claims = CreateClaims();
        claims.Remove(JoseClaimNames.Payload.Exp);

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheExpirationIsTheClockSkewAgo_IsValid()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Exp] = UtcNow.AddMinutes(-5).ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheExpirationIsOneSecondPastTheClockSkew_FailsWithExpired()
    {
        var claims = CreateClaims();
        claims[JoseClaimNames.Payload.Exp] = UtcNow
            .AddMinutes(-5)
            .AddSeconds(-1)
            .ToUnixTimeSeconds();

        var result = await IssueAndValidateAsync("", claims, CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.Expired, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheAlgorithmIsNotListed_FailsWithAlgorithmNotPermitted()
    {
        var result = await IssueAndValidateAsync(
            AlgorithmCodes.DigitalSignature.HmacSha384,
            "",
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAuthorizationResponse_WhenTheResponseIsUnsigned_FailsWithAlgorithmNotPermitted()
    {
        var result = await ValidateUnsignedAsync(CancellationToken.None);

        Assert.Equal(JwtValidationFailureCodes.AlgorithmNotPermitted, result.FailureCode);
    }

    #endregion
}
