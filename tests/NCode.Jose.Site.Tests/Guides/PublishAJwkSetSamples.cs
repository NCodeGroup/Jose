// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Jwk;
using NCode.Jwt;
using NCode.Jwt.AspNetCore;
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
}
