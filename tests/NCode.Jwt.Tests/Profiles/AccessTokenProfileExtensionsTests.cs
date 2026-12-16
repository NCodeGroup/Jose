// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1643, ADR-1644 and ADR-1645.
public sealed class AccessTokenProfileExtensionsTests
{
    private const string Issuer = "https://issuer.example";
    private const string Audience = "https://api.example";

    private static DateTimeOffset UtcNow { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private static ServiceProvider CreateProvider()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddSingleton<TimeProvider>(new FakeTimeProvider(UtcNow));
        serviceCollection.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return serviceCollection.BuildServiceProvider();
    }

    private static (SecretKey Key, JoseSigningCredentials Credentials) CreateSigning(
        ServiceProvider provider
    )
    {
        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "hmac-1" }, keyBytes);
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        return (key, new JoseSigningCredentials(key, hs256));
    }

    private static Dictionary<string, object> CreateClaims() =>
        new(StringComparer.Ordinal)
        {
            ["sub"] = "alice",
            ["client_id"] = "s6BhdRkqt3",
            ["jti"] = "dbe39bf3a3ba4238",
        };

    private static ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string tokenType,
        string audience,
        DateTimeOffset? issuedAt,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    ) =>
        IssueAndValidateAsync(
            tokenType,
            Issuer,
            audience,
            issuedAt,
            UtcNow.AddMinutes(5),
            claims,
            cancellationToken
        );

    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string tokenType,
        string issuer,
        string audience,
        DateTimeOffset? issuedAt,
        DateTimeOffset? expires,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    )
    {
        await using var provider = CreateProvider();
        var (key, credentials) = CreateSigning(provider);
        var encodingParameters = new JwtIssuanceParameters
        {
            TokenType = tokenType,
            EnsureTokenLifetime = false,
            SigningCredentials = credentials,
            Issuer = issuer,
            Audiences = [audience],
            IssuedAt = issuedAt,
            Expires = expires,
            ExtraPayloadClaims = claims,
        };
        var token = await provider
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(encodingParameters, cancellationToken);
        var validationParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }
            .UseValidationKeys([key])
            .ValidateAccessToken(Issuer, Audience);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region ValidateAccessToken Tests

    [Fact]
    public void ValidateAccessToken_WhenCalled_RequiresTheAccessTokenType()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        parameters.ValidateAccessToken(Issuer, Audience);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.AccessTokenJwt], requirement.ValidTokenTypes);
    }

    [Fact]
    public void ValidateAccessToken_WhenCalled_CapturesTheClockSkew()
    {
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
            ClockSkew = TimeSpan.FromMinutes(1),
        };

        parameters.ValidateAccessToken(Issuer, Audience);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenLifetimeRequirement>());
        Assert.Equal(TimeSpan.FromMinutes(1), requirement.ClockSkew);
    }

    [Fact]
    public void ValidateAccessToken_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAccessToken("", Audience)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public void ValidateAccessToken_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAccessToken(Issuer)
        );

        Assert.Equal("validAudiences", exception.ParamName);
    }

    [Fact]
    public void ValidateAccessToken_WhenAnAudienceIsEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAccessToken(Issuer, Audience, "")
        );

        Assert.Equal("validAudiences", exception.ParamName);
    }

    [Fact]
    public void ValidateAccessToken_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAccessToken(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateAccessToken_WhenTheSignatureAlgorithmsAreEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = [] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateAccessToken(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateAccessToken_WhenTheIssuerIsNull_ThrowsArgumentNullException()
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAccessToken(null!, Audience)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public void ValidateAccessToken_WhenTheAudiencesAreNull_ThrowsArgumentNullException()
    {
        var parameters = ProfileTestParameters.Create();
        IEnumerable<string> validAudiences = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAccessToken(Issuer, validAudiences)
        );

        Assert.Equal("validAudiences", exception.ParamName);
    }

    [Fact]
    public void ValidateAccessToken_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateAccessToken(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenTheTokenHasEveryRequiredClaim_IsValid()
    {
        var result = await IssueAndValidateAsync(
            "at+jwt",
            Audience,
            UtcNow,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenTheTypeIsApplicationAtJwt_IsValid()
    {
        var result = await IssueAndValidateAsync(
            "application/at+jwt",
            Audience,
            UtcNow,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenTheTypeIsJwt_FailsWithInvalidTokenType()
    {
        var result = await IssueAndValidateAsync(
            "JWT",
            Audience,
            UtcNow,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenAnIdTokenIsPresented_FailsWithInvalidTokenType()
    {
        // RFC 9068 section 5 refuses an ID token by its type, not by its claim set.
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["sub"] = "alice",
            ["client_id"] = "s6BhdRkqt3",
            ["jti"] = "dbe39bf3a3ba4238",
            ["nonce"] = "n-0S6_WzA2Mj",
            ["auth_time"] = UtcNow.ToUnixTimeSeconds(),
            ["azp"] = "s6BhdRkqt3",
        };

        var result = await IssueAndValidateAsync(
            "JWT",
            Audience,
            UtcNow,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenTheAudienceIsAnother_FailsWithInvalidAudience()
    {
        var result = await IssueAndValidateAsync(
            "at+jwt",
            "https://other.example",
            UtcNow,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenTheIssuedAtIsMissing_FailsWithInvalidLifetime()
    {
        var result = await IssueAndValidateAsync(
            "at+jwt",
            Audience,
            null,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenTheIssuerIsAnother_FailsWithInvalidIssuer()
    {
        var result = await IssueAndValidateAsync(
            "at+jwt",
            "https://other-issuer.example",
            Audience,
            UtcNow,
            UtcNow.AddMinutes(5),
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateAccessToken_WhenTheExpirationIsMissing_FailsWithInvalidLifetime()
    {
        var result = await IssueAndValidateAsync(
            "at+jwt",
            Issuer,
            Audience,
            UtcNow,
            null,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("client_id")]
    [InlineData("jti")]
    public async Task ValidateAccessToken_WhenARequiredClaimIsMissing_FailsWithMissingRequiredClaim(
        string claimName
    )
    {
        var claims = CreateClaims();
        claims.Remove(claimName);

        var result = await IssueAndValidateAsync(
            "at+jwt",
            Audience,
            UtcNow,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    #endregion
}
