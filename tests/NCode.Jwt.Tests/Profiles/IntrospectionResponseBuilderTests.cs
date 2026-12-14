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
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Profiles;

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

    private static JoseSigningCredentials CreateCredentials()
    {
        using var provider = CreateProvider();
        return CreateSigning(provider).Credentials;
    }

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
    public void Constructor_WhenTheResponseHasNoActiveMember_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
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
    public void Constructor_WhenAnInactiveResponseHoldsAnotherMember_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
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
    public void Constructor_WhenTheActiveMemberIsNotABoolean_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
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
    public void Constructor_WhenTheResponseIsNull_ThrowsArgumentNullException()
    {
        var credentials = CreateCredentials();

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
    public void Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, "", Audience, UtcNow, response)
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
        var response = CreateResponse();

        var exception = Assert.Throws<ArgumentException>(() =>
            new IntrospectionResponseBuilder(credentials, Issuer, default, UtcNow, response)
        );

        Assert.Equal("audience", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenAnAudienceIsEmpty_ThrowsArgumentException()
    {
        var credentials = CreateCredentials();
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
    public void Build_WhenCalled_SetsTheIntrospectionTypeAndNoLifetime()
    {
        var parameters = new IntrospectionResponseBuilder(
            CreateCredentials(),
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        ).Build();

        Assert.Equal(JoseTokenTypes.TokenIntrospectionJwt, parameters.TokenType);
        Assert.False(parameters.EnsureTokenLifetime);
        Assert.Null(parameters.Expires);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.TokenIntrospection)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Nbf)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWritesOrProhibits_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "other-value" },
        };

        var exception = Assert.Throws<InvalidOperationException>(() => builder.Build());

        Assert.Equal(
            $"The extra payload claims hold the '{claimName}' claim, which the builder writes.",
            exception.Message
        );
    }

    [Fact]
    public async Task Build_WhenAnExtraClaimIsAnother_WritesIt()
    {
        const string claimName = "https://issuer.example/tenant";
        await using var provider = ValidationContexts.CreateProvider();
        var credentials = ProfileTestKeys.CreateSigningCredentials(provider);
        var builder = new IntrospectionResponseBuilder(
            credentials,
            Issuer,
            Audience,
            UtcNow,
            CreateResponse()
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { [claimName] = "tenant-1" },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("tenant-1", parameters.ExtraPayloadClaims[claimName]);
        Assert.True(
            parameters.ExtraPayloadClaims.ContainsKey(JoseClaimNames.Payload.TokenIntrospection)
        );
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
