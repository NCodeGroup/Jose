// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt;
using NCode.Jwt.AspNetCore;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class AuthenticateBearerTokensSamples
{
    private static DateTimeOffset StartTime { get; } =
        new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private sealed class AuthorityHandler : HttpMessageHandler
    {
        public string KeySet { get; set; } = """{"keys":[]}""";

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            var isMetadata =
                request.RequestUri?.AbsolutePath == "/.well-known/openid-configuration";
            var content = new StringContent(
                isMetadata
                    ? """{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/jwks"}"""
                    : KeySet,
                SecureEncoding.UTF8
            );
            content.Headers.ContentType = new MediaTypeHeaderValue(
                isMetadata ? "application/json" : "application/jwk-set+json"
            );
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = content,
            };
            return Task.FromResult(response);
        }
    }

    private static SecretKey CreateAuthorityKey(IServiceProvider services)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = "key-1", Algorithm = "ES256" }, ecdsa);
    }

    private static string Publish(IServiceProvider services, SecretKey key)
    {
        var catalog = services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(catalog.TryGet(key.KeyType, out var projection));
        var publicKey = projection.ExportPublicKey(key);
        Assert.NotNull(publicKey);
        return $$"""{"keys":[{{publicKey.ToJsonString()}}]}""";
    }

    private static SecretKey CreateKey(IServiceProvider services) =>
        services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = "hmac-1" },
                RandomNumberGenerator.GetBytes(32)
            );

    private static ValueTask<string> IssueAsync(
        IServiceProvider services,
        SecretKey key,
        CancellationToken cancellationToken
    )
    {
        var algorithms = services
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        var algorithmName = key.Metadata.Algorithm ?? "HS256";
        if (!algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm))
            Assert.Fail($"{algorithmName} is not registered.");

        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        return services
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(
                new JwtIssuanceParameters
                {
                    SigningCredentials = new JoseSigningCredentials(key, algorithm),
                    Issuer = "https://issuer.example",
                    Audiences = ["https://api.example"],
                    IssuedAt = now,
                    NotBefore = now,
                    Expires = now.AddMinutes(5),
                    SubjectClaims = [new Claim("sub", "alice")],
                },
                cancellationToken
            );
    }

    private static async ValueTask<(HttpStatusCode Status, string Body)> GetAsync(
        WebApplication app,
        string path,
        string token,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var client = app.GetTestClient();
        using var response = await client.SendAsync(request, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        return (response.StatusCode, body);
    }

    [Fact]
    public async Task SiteBearerServicesSample_Runs()
    {
        var issuerKeys = new List<SecretKey>();
        var builder = WebApplication.CreateSlimBuilder();

        // begin-snippet: SiteBearerServices
        var jwt = builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        builder
            .Services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, options =>
            {
                options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
                options
                    .ValidationParameters.UseValidationKeys(issuerKeys)
                    .ValidateIssuer("https://issuer.example")
                    .ValidateAudience("https://api.example")
                    .ValidateTokenLifetime();
            });
        builder.Services.AddAuthorization();
        // end-snippet

        await using var app = builder.Build();
        issuerKeys.Add(CreateKey(app.Services));

        app.Services.GetRequiredService<IStartupValidator>().Validate();
        var scheme = await app
            .Services.GetRequiredService<IAuthenticationSchemeProvider>()
            .GetSchemeAsync(JwtAuthenticationDefaults.AuthenticationScheme);

        Assert.NotNull(scheme);
    }

    [Fact]
    public async Task SiteBearerAccessTokenSample_Runs()
    {
        var issuerKeys = new List<SecretKey>();
        var builder = WebApplication.CreateSlimBuilder();
        var jwt = builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();

        // begin-snippet: SiteBearerAccessToken
        builder
            .Services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, options =>
            {
                options.ValidationParameters.ValidSignatureAlgorithms =
                [
                    "RS256",
                    "ES256",
                ];
                options
                    .ValidationParameters.UseValidationKeys(issuerKeys)
                    .ValidateAccessToken("https://issuer.example", "https://api.example");
            });
        // end-snippet
        builder.Services.AddAuthorization();

        await using var app = builder.Build();

        app.Services.GetRequiredService<IStartupValidator>().Validate();
        var parameters = app
            .Services.GetRequiredService<IOptionsMonitor<JwtAuthenticationOptions>>()
            .Get(JwtAuthenticationDefaults.AuthenticationScheme)
            .ValidationParameters;

        Assert.Contains(parameters.Requirements, requirement =>
            requirement is TokenTypeRequirement
        );
    }

    [Fact]
    public async Task SiteBearerPipelineSample_Runs()
    {
        var issuerKeys = new List<SecretKey>();
        var builder = WebApplication.CreateSlimBuilder();
        var time = new FakeTimeProvider(StartTime);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.WebHost.UseTestServer();
        var jwt = builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        builder
            .Services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, options =>
            {
                options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
                options
                    .ValidationParameters.UseValidationKeys(issuerKeys)
                    .ValidateIssuer("https://issuer.example")
                    .ValidateAudience("https://api.example")
                    .ValidateTokenLifetime();
            });
        builder.Services.AddAuthorization();

        // begin-snippet: SiteBearerPipeline
        var app = builder.Build();

        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/orders", [Authorize] (ClaimsPrincipal user) =>
            $"Orders of {user.FindFirst("sub")?.Value}"
        );
        // end-snippet

        await using var host = app;
        var key = CreateKey(app.Services);
        issuerKeys.Add(key);
        var cancellationToken = CancellationToken.None;
        await app.StartAsync(cancellationToken);
        var token = await IssueAsync(app.Services, key, cancellationToken);

        var (status, body) = await GetAsync(app, "/orders", token, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("Orders of alice", body);
    }

    [Fact]
    public async Task SiteBearerQueryTokenSample_Runs()
    {
        var issuerKeys = new List<SecretKey>();
        var builder = WebApplication.CreateSlimBuilder();
        var time = new FakeTimeProvider(StartTime);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.WebHost.UseTestServer();
        var jwt = builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        builder
            .Services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, options =>
            {
                options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
                options
                    .ValidationParameters.UseValidationKeys(issuerKeys)
                    .ValidateIssuer("https://issuer.example")
                    .ValidateAudience("https://api.example")
                    .ValidateTokenLifetime();

                // begin-snippet: SiteBearerQueryToken
                options.Events.OnMessageReceived = (context, _) =>
                {
                    if (context.Request.Path.StartsWithSegments("/hub"))
                        context.Token = context.Request.Query["access_token"];

                    return ValueTask.CompletedTask;
                };
                // end-snippet
            });
        builder.Services.AddAuthorization();

        await using var app = builder.Build();
        var key = CreateKey(app.Services);
        issuerKeys.Add(key);

        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/hub", [Authorize] () => "connected");

        var cancellationToken = CancellationToken.None;
        await app.StartAsync(cancellationToken);
        var token = await IssueAsync(app.Services, key, cancellationToken);

        using var client = app.GetTestClient();
        using var response = await client.GetAsync(
            $"/hub?access_token={token}",
            cancellationToken
        );

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            "connected",
            await response.Content.ReadAsStringAsync(cancellationToken)
        );
    }

    [Fact]
    public async Task SiteBearerAuthoritySample_Runs()
    {
        var authorityHandler = new AuthorityHandler();
        var builder = WebApplication.CreateSlimBuilder();
        var time = new FakeTimeProvider(StartTime);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.WebHost.UseTestServer();

        // begin-snippet: SiteBearerAuthority
        var jose = builder.Services.AddSecretsLibrary().AddJoseLibrary();
        var jwt = jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary()
            .AddProviderMetadataSource("authority", options =>
                options.Issuer = "https://issuer.example"
            );
        builder
            .Services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, (options, services) =>
            {
                var authority = services.GetRequiredKeyedService<IProviderMetadataSource>(
                    "authority"
                );
                options.ValidationParameters.ValidSignatureAlgorithms = ["ES256"];
                options
                    .ValidationParameters.UseProviderMetadataSources(authority)
                    .ValidateIssuer(authority.Issuer)
                    .ValidateAudience("https://api.example")
                    .ValidateTokenLifetime();
            });
        builder.Services.AddAuthorization();
        // end-snippet

        builder
            .Services.AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() => authorityHandler);
        await using var app = builder.Build();
        var key = CreateAuthorityKey(app.Services);
        authorityHandler.KeySet = Publish(app.Services, key);

        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/orders", [Authorize] (ClaimsPrincipal user) =>
            $"Orders of {user.FindFirst("sub")?.Value}"
        );

        var cancellationToken = CancellationToken.None;
        await app.StartAsync(cancellationToken);
        var token = await IssueAsync(app.Services, key, cancellationToken);

        var (status, body) = await GetAsync(app, "/orders", token, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("Orders of alice", body);
    }
}
