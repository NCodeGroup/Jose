// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery;
using NCode.Jwk;
using NCode.Jwt;
using NCode.Jwt.AspNetCore;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class PublishAJwkSetSamples
{
    private const string Path = "/.well-known/jwks.json";

    private static DateTimeOffset StartTime { get; } =
        new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static SecretKey CreateKey(IServiceProvider services)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = "key-1", Algorithm = "ES256" }, ecdsa);
    }

    private static WebApplicationBuilder CreateIssuerBuilder(FakeTimeProvider time)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return builder;
    }

    private static async ValueTask<(
        WebApplication Issuer,
        SecretKey Key
    )> StartIssuerAsync(FakeTimeProvider time, CancellationToken cancellationToken)
    {
        var builder = CreateIssuerBuilder(time);
        var issuer = builder.Build();
        var key = CreateKey(issuer.Services);
        var factory =
            issuer.Services.GetRequiredService<ISecretKeyCollectionProviderFactory>();
        var signingKeys = factory.CreateStatic([key]);
        issuer.MapJsonWebKeySet(Path, options =>
            options.KeyCollectionProvider = signingKeys
        );
        await issuer.StartAsync(cancellationToken);
        return (issuer, key);
    }

    private static ValueTask<string> IssueAsync(
        IServiceProvider services,
        SecretKey key,
        CancellationToken cancellationToken
    )
    {
        var algorithms = services
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            Assert.Fail("ES256 is not registered.");
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        return services
            .GetRequiredService<IJwtEncoder>()
            .EncodeAsync(
                new JwtEncodingParameters
                {
                    SigningCredentials = new JoseSigningCredentials(key, es256),
                    Issuer = "https://issuer.example",
                    IssuedAt = now,
                    NotBefore = now,
                    Expires = now.AddMinutes(5),
                    SubjectClaims = [new Claim("sub", "alice")],
                },
                cancellationToken
            );
    }

    private static ServiceCollection CreateRelyingPartyServices(
        WebApplication issuer,
        FakeTimeProvider time
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(time);

        // begin-snippet: SiteJwksRelyingParty
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary()
            .AddJsonWebKeySetSource("issuer", options =>
                options.Address = "https://issuer.example/.well-known/jwks.json"
            );
        // end-snippet

        services
            .AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() =>
                issuer.GetTestServer().CreateHandler()
            );
        return services;
    }

    [Fact]
    public async Task SiteJwksEndpointSample_Runs()
    {
        var builder = CreateIssuerBuilder(new FakeTimeProvider(StartTime));
        await using var app = builder.Build();
        List<SecretKey> issuerKeys = [CreateKey(app.Services)];

        // begin-snippet: SiteJwksEndpoint
        var factory =
            app.Services.GetRequiredService<ISecretKeyCollectionProviderFactory>();
        var signingKeys = factory.CreateStatic(issuerKeys);

        app.MapJsonWebKeySet("/.well-known/jwks.json", options =>
        {
            options.KeyCollectionProvider = signingKeys;
            options.CacheMaxAge = TimeSpan.FromHours(1);
        });
        // end-snippet

        await app.StartAsync(CancellationToken.None);
        using var client = app.GetTestClient();
        var body = await client.GetStringAsync(Path, CancellationToken.None);

        var key = Assert.Single(JsonWebKeySet.Parse(body).Keys);
        Assert.Equal("key-1", key.KeyId);
    }

    [Fact]
    public async Task SiteJwksHostPolicySample_Runs()
    {
        var builder = CreateIssuerBuilder(new FakeTimeProvider(StartTime));
        builder.Services.AddCors(cors =>
            cors.AddPolicy("relying-parties", policy =>
                policy.WithOrigins("https://app.example").WithMethods("GET")
            )
        );
        builder.Services.AddAuthorization(authorization =>
            authorization.FallbackPolicy = new AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .Build()
        );
        await using var app = builder.Build();

        // begin-snippet: SiteJwksHostPolicy
        app.UseCors();
        app.UseAuthorization();
        app.MapJsonWebKeySet("/.well-known/jwks.json")
            .RequireCors("relying-parties")
            .AllowAnonymous();
        // end-snippet

        await app.StartAsync(CancellationToken.None);
        using var client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, Path);
        request.Headers.Add("Origin", "https://app.example");
        using var response = await client.SendAsync(request, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            ["https://app.example"],
            response.Headers.GetValues("Access-Control-Allow-Origin")
        );
    }

    [Fact]
    public async Task SiteJwksRelyingPartySample_Runs()
    {
        var time = new FakeTimeProvider(StartTime);
        var (issuer, _) = await StartIssuerAsync(time, CancellationToken.None);
        await using var started = issuer;
        var services = CreateRelyingPartyServices(issuer, time);

        await using var provider = services.BuildServiceProvider();
        var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");

        var keys = await source.GetKeysAsync("key-1", CancellationToken.None);

        var key = Assert.Single(keys);
        Assert.Equal("key-1", key.Metadata.KeyId);
    }

    [Fact]
    public async Task SiteJwksValidateSample_Runs()
    {
        var time = new FakeTimeProvider(StartTime);
        var (issuer, key) = await StartIssuerAsync(time, CancellationToken.None);
        await using var started = issuer;
        var token = await IssueAsync(issuer.Services, key, CancellationToken.None);
        var services = CreateRelyingPartyServices(issuer, time);
        await using var relyingParty = services.BuildServiceProvider();
        var validator = relyingParty.GetRequiredService<IJwtValidator>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteJwksValidate
        var source = relyingParty.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseJsonWebKeySetSource(source)
            .ValidateIssuer("https://issuer.example")
            .ValidateTokenLifeTime();

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        // end-snippet

        Assert.True(result.IsValid, result.FailureCode);
    }
}
