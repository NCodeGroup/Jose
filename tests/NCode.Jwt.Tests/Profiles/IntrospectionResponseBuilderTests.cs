// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Profiles;

// See ADR-1643 decision 6.
public sealed class IntrospectionResponseBuilderTests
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

    /// <summary>
    /// Creates HS256 credentials over a new key from <paramref name="provider"/>, which the test owns and disposes.
    /// </summary>
    /// <param name="provider">The provider that holds the key factory and the algorithms.</param>
    /// <returns>The new credentials.</returns>
    private static JoseSigningCredentials CreateCredentials(ServiceProvider provider) =>
        CreateSigning(provider).Credentials;

    private static Dictionary<string, object> CreateResponse() =>
        new(StringComparer.Ordinal) { ["active"] = true, ["scope"] = "orders.read" };

    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        IReadOnlyDictionary<string, object> tokenIntrospection,
        CancellationToken cancellationToken
    )
    {
        await using var provider = CreateProvider();
        var (key, credentials) = CreateSigning(provider);
        var builder = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            tokenIntrospection
        );
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(builder.Build(), cancellationToken);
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

    #region Constructor Tests

    [Fact]
    public async Task Constructor_WhenTheResponseHasNoActiveMember_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["scope"] = "orders.read",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnInactiveResponseHoldsAnotherMember_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["active"] = false,
            ["scope"] = "orders.read",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheActiveMemberIsNotABoolean_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["active"] = "true",
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheResponseIsNull_ThrowsArgumentNullException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, Audience, UtcNow, null!)
        );

        Assert.Equal("tokenIntrospection", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheSigningCredentialsAreNull_ThrowsArgumentNullException()
    {
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new IntrospectionResponseBuilder(null!, Issuer, Audience, UtcNow, response)
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, "", Audience, UtcNow, response)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, default, UtcNow, response)
        );

        Assert.Equal("audience", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnAudienceIsEmpty_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);
        var response = CreateResponse();
        var audience = new StringValues([Audience, ""]);

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, audience, UtcNow, response)
        );

        Assert.Equal("audience", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheIntrospectionTypeAndNoLifetime()
    {
        await using var provider = CreateProvider();
        var parameters = new IntrospectionResponseBuilder(
            CreateCredentials(provider),
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        ).Build();

        Assert.Equal(JoseTokenTypes.TokenIntrospectionJwt, parameters.TokenType);
        Assert.False(parameters.EnsureTokenLifetime);
        Assert.Null(parameters.Expires);
    }

    [Fact]
    public async Task Build_WhenTheResponseIsEncoded_ValidatesUnderTheIntrospectionResponseProfile()
    {
        var result = await IssueAndValidateAsync(CreateResponse(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenTheResponseIsEncoded_WritesTheResponseAsAJsonObject()
    {
        var result = await IssueAndValidateAsync(CreateResponse(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.True(
            result.DecodedJwt.Payload.TryGetProperty("token_introspection", out var response)
        );
        Assert.Equal(JsonValueKind.Object, response.ValueKind);
        Assert.True(response.TryGetProperty("active", out var active));
        Assert.Equal(JsonValueKind.True, active.ValueKind);
        Assert.True(response.TryGetProperty("scope", out var scope));
        Assert.Equal("orders.read", scope.GetString());
    }

    [Fact]
    public async Task Build_WhenTheResponseIsEncoded_WritesNoExp()
    {
        var result = await IssueAndValidateAsync(CreateResponse(), CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.False(result.DecodedJwt.Payload.TryGetProperty("exp", out _));
    }

    [Fact]
    public async Task Build_WhenTheResponseIsInactive_WritesOnlyAnActiveMemberThatIsFalse()
    {
        var response = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["active"] = false,
        };

        var result = await IssueAndValidateAsync(response, CancellationToken.None);

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.True(
            result.DecodedJwt.Payload.TryGetProperty("token_introspection", out var introspection)
        );
        var member = Assert.Single(introspection.EnumerateObject());
        Assert.Equal("active", member.Name);
        Assert.Equal(JsonValueKind.False, member.Value.ValueKind);
    }

    #endregion
}
