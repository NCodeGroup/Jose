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
public sealed class AccessTokenBuilderTests
{
    private const string Issuer = "https://issuer.example";
    private const string Audience = "https://api.example";
    private const string Subject = "alice";
    private const string ClientId = "s6BhdRkqt3";
    private const string TokenId = "dbe39bf3a3ba4238";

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

    private static AccessTokenBuilder CreateBuilder(JoseSigningCredentials credentials) =>
        new(
            credentials,
            Issuer,
            Audience,
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        );

    private static async ValueTask<JwtValidationResult> IssueAndValidateAsync(
        Func<JoseSigningCredentials, AccessTokenBuilder> createBuilder,
        CancellationToken cancellationToken
    )
    {
        await using var provider = CreateProvider();
        var (key, credentials) = CreateSigning(provider);
        var token = await provider
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(createBuilder(credentials).Build(), cancellationToken);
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

    #region Constructor Tests

    [Fact]
    public async Task Constructor_WhenTheSubjectIsEmpty_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                Audience,
                "",
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("subject", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenNoAudienceIsGiven_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                default,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("audience", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheTokenExpiresWhenItIsIssued_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                Audience,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow
            )
        );

        Assert.Equal("expires", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheSigningCredentialsAreNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new AccessTokenBuilder(
                null!,
                Issuer,
                Audience,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheIssuerIsEmpty_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                "",
                Audience,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("issuer", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheClientIdIsEmpty_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                Audience,
                Subject,
                "",
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("clientId", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenTheTokenIdIsEmpty_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                Audience,
                Subject,
                ClientId,
                "",
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("tokenId", exception.ParamName);
    }

    [Fact]
    public async Task Constructor_WhenAnAudienceIsEmpty_ThrowsArgumentException()
    {
        await using var provider = CreateProvider();
        var credentials = CreateCredentials(provider);
        var audience = new StringValues([Audience, ""]);

        var exception = Assert.Throws<ArgumentException>(() =>
            new AccessTokenBuilder(
                credentials,
                Issuer,
                audience,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
        );

        Assert.Equal("audience", exception.ParamName);
    }

    #endregion

    #region Build Tests

    [Fact]
    public async Task Build_WhenCalled_SetsTheAccessTokenType()
    {
        await using var provider = CreateProvider();
        var parameters = CreateBuilder(CreateCredentials(provider)).Build();

        Assert.Equal(JoseTokenTypes.AccessTokenJwt, parameters.TokenType);
    }

    [Fact]
    public async Task Build_WhenCalled_SetsTheRequiredClaims()
    {
        await using var provider = CreateProvider();
        var parameters = CreateBuilder(CreateCredentials(provider)).Build();

        Assert.Equal(Issuer, parameters.Issuer);
        Assert.Equal(Audience, parameters.Audience.ToString());
        Assert.Equal(UtcNow, parameters.IssuedAt);
        Assert.Equal(UtcNow.AddMinutes(5), parameters.Expires);
        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal(Subject, parameters.ExtraPayloadClaims["sub"]);
        Assert.Equal(ClientId, parameters.ExtraPayloadClaims["client_id"]);
        Assert.Equal(TokenId, parameters.ExtraPayloadClaims["jti"]);
    }

    [Fact]
    public async Task Build_WhenScopesAreSet_JoinsThemWithSpaces()
    {
        await using var provider = CreateProvider();
        var builder = new AccessTokenBuilder(
            CreateCredentials(provider),
            Issuer,
            Audience,
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Scopes = ["openid", "orders.read"],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("openid orders.read", parameters.ExtraPayloadClaims["scope"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("orders.read orders.write")]
    public async Task Build_WhenAScopeIsEmptyOrHoldsASpace_ThrowsInvalidOperationException(
        string scope
    )
    {
        await using var provider = CreateProvider();
        var builder = new AccessTokenBuilder(
            CreateCredentials(provider),
            Issuer,
            Audience,
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Scopes = [scope],
        };

        Assert.Throws<InvalidOperationException>(() => builder.Build());
    }

    [Fact]
    public async Task Build_WhenTheScopesAreEmpty_WritesNoScopeClaim()
    {
        await using var provider = CreateProvider();
        var builder = new AccessTokenBuilder(
            CreateCredentials(provider),
            Issuer,
            Audience,
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Scopes = [],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.DoesNotContain("scope", parameters.ExtraPayloadClaims);
    }

    [Fact]
    public async Task Build_WhenTheRolesAreEmpty_WritesNoRolesClaim()
    {
        await using var provider = CreateProvider();
        var builder = new AccessTokenBuilder(
            CreateCredentials(provider),
            Issuer,
            Audience,
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            Roles = [],
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.DoesNotContain("roles", parameters.ExtraPayloadClaims);
    }

    [Theory]
    [InlineData(JoseClaimNames.Payload.Iss)]
    [InlineData(JoseClaimNames.Payload.Aud)]
    [InlineData(JoseClaimNames.Payload.Iat)]
    [InlineData(JoseClaimNames.Payload.Exp)]
    [InlineData(JoseClaimNames.Payload.Sub)]
    [InlineData(JoseClaimNames.Payload.ClientId)]
    [InlineData(JoseClaimNames.Payload.Jti)]
    [InlineData(JoseClaimNames.Payload.Scope)]
    [InlineData(JoseClaimNames.Payload.AuthTime)]
    [InlineData(JoseClaimNames.Payload.Acr)]
    [InlineData(JoseClaimNames.Payload.Amr)]
    [InlineData(JoseClaimNames.Payload.Roles)]
    [InlineData(JoseClaimNames.Payload.Groups)]
    [InlineData(JoseClaimNames.Payload.Entitlements)]
    public async Task Build_WhenAnExtraClaimIsOneTheBuilderWrites_ThrowsInvalidOperationException(
        string claimName
    )
    {
        await using var provider = CreateProvider();
        var builder = new AccessTokenBuilder(
            CreateCredentials(provider),
            Issuer,
            Audience,
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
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
        await using var provider = CreateProvider();
        var builder = new AccessTokenBuilder(
            CreateCredentials(provider),
            Issuer,
            Audience,
            Subject,
            ClientId,
            TokenId,
            UtcNow,
            UtcNow.AddMinutes(5)
        )
        {
            ExtraPayloadClaims = new Dictionary<string, object> { ["cnf"] = "confirmation" },
        };

        var parameters = builder.Build();

        Assert.NotNull(parameters.ExtraPayloadClaims);
        Assert.Equal("confirmation", parameters.ExtraPayloadClaims["cnf"]);
    }

    [Fact]
    public async Task Build_WhenTheTokenIsEncoded_ValidatesUnderTheAccessTokenProfile()
    {
        var result = await IssueAndValidateAsync(
            credentials => new AccessTokenBuilder(
                credentials,
                Issuer,
                Audience,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                Scopes = ["openid", "orders.read"],
                AuthenticationTime = UtcNow.AddMinutes(-1),
                AuthenticationContextClass = "urn:mace:incommon:iap:silver",
                AuthenticationMethods = ["pwd", "otp"],
                Groups = ["admins"],
                Entitlements = ["orders"],
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
    }

    [Fact]
    public async Task Build_WhenRolesAreSet_WritesThemAsAJsonArray()
    {
        var result = await IssueAndValidateAsync(
            credentials => new AccessTokenBuilder(
                credentials,
                Issuer,
                Audience,
                Subject,
                ClientId,
                TokenId,
                UtcNow,
                UtcNow.AddMinutes(5)
            )
            {
                Roles = ["reader", "writer"],
            },
            CancellationToken.None
        );

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.True(result.DecodedJwt.Payload.TryGetProperty("roles", out var roles));
        Assert.Equal(JsonValueKind.Array, roles.ValueKind);
        Assert.Equal(["reader", "writer"], roles.EnumerateArray().Select(x => x.GetString()));
    }

    #endregion
}
