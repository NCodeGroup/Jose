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

// See ADR-1641, ADR-1643 and ADR-1644.
public sealed class IntrospectionResponseProfileExtensionsTests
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
            ["token_introspection"] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["active"] = true,
                ["scope"] = "orders.read",
            },
        };

    private static ValueTask<JwtValidationResult> IssueAndValidateAsync(
        string tokenType,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    ) =>
        IssueAndValidateAsync(tokenType, Issuer, Audience, UtcNow, null, claims, cancellationToken);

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
            .ValidateIntrospectionResponse(Issuer, Audience);

        return await provider
            .GetRequiredService<IJwtValidator>()
            .ValidateAsync(token, validationParameters, cancellationToken);
    }

    #region ValidateIntrospectionResponse Tests

    [Fact]
    public void ValidateIntrospectionResponse_WhenCalled_RequiresTheIntrospectionType()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        parameters.ValidateIntrospectionResponse(Issuer, Audience);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenTypeRequirement>());
        Assert.Equal([JoseTokenTypes.TokenIntrospectionJwt], requirement.ValidTokenTypes);
    }

    [Fact]
    public void ValidateIntrospectionResponse_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIntrospectionResponse("", Audience)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public void ValidateIntrospectionResponse_WhenNoSignatureAlgorithmIsStated_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIntrospectionResponse(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateIntrospectionResponse_WhenTheIssuerIsNull_ThrowsArgumentNullException()
    {
        var parameters = ProfileTestParameters.Create();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIntrospectionResponse(null!, Audience)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public void ValidateIntrospectionResponse_WhenTheAudiencesAreNull_ThrowsArgumentNullException()
    {
        var parameters = ProfileTestParameters.Create();
        IEnumerable<string> validAudiences = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIntrospectionResponse(Issuer, validAudiences)
        );

        Assert.Equal("validAudiences", exception.ParamName);
    }

    [Fact]
    public void ValidateIntrospectionResponse_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        JwtValidationParameters parameters = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            parameters.ValidateIntrospectionResponse(Issuer, Audience)
        );

        Assert.Equal("parameters", exception.ParamName);
    }

    [Fact]
    public void ValidateIntrospectionResponse_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIntrospectionResponse(Issuer)
        );

        Assert.Equal("validAudiences", exception.ParamName);
    }

    [Fact]
    public void ValidateIntrospectionResponse_WhenAnAudienceIsEmpty_ThrowsArgumentException()
    {
        var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            parameters.ValidateIntrospectionResponse(Issuer, Audience, "")
        );

        Assert.Equal("validAudiences", exception.ParamName);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheResponseHasNoExp_IsValid()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.TokenIntrospectionJwt,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheIssuerIsAnother_FailsWithInvalidIssuer()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.TokenIntrospectionJwt,
            "https://other-issuer.example",
            Audience,
            UtcNow,
            null,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheAudienceIsAnother_FailsWithInvalidAudience()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.TokenIntrospectionJwt,
            Issuer,
            "https://other.example",
            UtcNow,
            null,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidAudience, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheIssuedAtIsMissing_FailsWithInvalidLifetime()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.TokenIntrospectionJwt,
            Issuer,
            Audience,
            null,
            null,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidLifetime, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheExpirationHasPassed_FailsWithExpired()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.TokenIntrospectionJwt,
            Issuer,
            Audience,
            UtcNow.AddHours(-2),
            UtcNow.AddHours(-1),
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.Expired, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheTypeIsTheAccessTokenType_FailsWithInvalidTokenType()
    {
        var result = await IssueAndValidateAsync(
            JoseTokenTypes.AccessTokenJwt,
            CreateClaims(),
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidTokenType, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheIntrospectionClaimIsMissing_FailsWithMissingRequiredClaim()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal) { ["active"] = true };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.TokenIntrospectionJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.MissingRequiredClaim, result.FailureCode);
    }

    [Fact]
    public async Task ValidateIntrospectionResponse_WhenTheIntrospectionClaimIsAString_FailsWithInvalidClaim()
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["token_introspection"] = "active",
        };

        var result = await IssueAndValidateAsync(
            JoseTokenTypes.TokenIntrospectionJwt,
            claims,
            CancellationToken.None
        );

        Assert.Equal(JwtValidationFailureCodes.InvalidClaim, result.FailureCode);
    }

    #endregion
}
