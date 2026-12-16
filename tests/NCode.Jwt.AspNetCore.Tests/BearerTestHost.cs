// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// The host the authentication tests run against: the JWT bearer scheme on a TestHost server with a few endpoints.
/// </summary>
internal sealed class BearerTestHost(
    WebApplication app,
    SecretKey key,
    SecretKey otherKey,
    FakeTimeProvider time
) : IAsyncDisposable
{
    public const string Issuer = "https://issuer.example";

    public const string Audience = "https://api.example";

    public const string KeyId = "hmac-1";

    public static DateTimeOffset StartTime { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public WebApplication App { get; } = app;

    public SecretKey Key { get; } = key;

    public SecretKey OtherKey { get; } = otherKey;

    public FakeTimeProvider Time { get; } = time;

    public static ValueTask<BearerTestHost> StartAsync(
        Action<JwtAuthenticationOptions> configure,
        CancellationToken cancellationToken
    ) => StartAsync(configure, NullLoggerProvider.Instance, cancellationToken);

    public static ValueTask<BearerTestHost> StartAsync(
        Action<JwtAuthenticationOptions> configure,
        Action<IServiceCollection> configureServices,
        CancellationToken cancellationToken
    ) => StartAsync(configure, NullLoggerProvider.Instance, configureServices, cancellationToken);

    public static ValueTask<BearerTestHost> StartAsync(
        Action<JwtAuthenticationOptions> configure,
        ILoggerProvider loggerProvider,
        CancellationToken cancellationToken
    ) => StartAsync(configure, loggerProvider, static _ => { }, cancellationToken);

    public static async ValueTask<BearerTestHost> StartAsync(
        Action<JwtAuthenticationOptions> configure,
        ILoggerProvider loggerProvider,
        Action<IServiceCollection> configureServices,
        CancellationToken cancellationToken
    )
    {
        SecretKey? key = null;

        var builder = WebApplication.CreateSlimBuilder();
        var time = new FakeTimeProvider(StartTime);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.Logging.AddProvider(loggerProvider);
        builder.WebHost.UseTestServer();

        var jwt = builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        builder
            .Services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, options =>
            {
                options.ValidationParameters.ValidSignatureAlgorithms = ["HS256"];
                options.ValidationParameters.UseValidationKeys([
                    key ?? throw new InvalidOperationException("The key is not made yet."),
                ]);
                options.ValidationParameters.ValidateIssuer(Issuer);
                options.ValidationParameters.ValidateAudience(Audience);
                options.ValidationParameters.ValidateTokenLifetime();
                configure(options);
            });
        builder.Services.AddAuthorization();
        configureServices(builder.Services);

        var app = builder.Build();

        var keyFactory = app.Services.GetRequiredService<ISecretKeyFactory>();
        var metadata = new KeyMetadata { KeyId = KeyId };
        key = keyFactory.CreateSymmetric(metadata, RandomNumberGenerator.GetBytes(64));
        var otherKey = keyFactory.CreateSymmetric(metadata, RandomNumberGenerator.GetBytes(64));

        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/orders", [Authorize] (ClaimsPrincipal user) => user.FindFirst("sub")?.Value);
        app.MapPost("/orders", [Authorize] (ClaimsPrincipal user) => user.FindFirst("sub")?.Value);
        app.MapGet("/admin", [Authorize(Roles = "admin")] () => "admin");
        app.MapGet("/result", async (HttpContext context) =>
        {
            var result = await context.AuthenticateAsync(
                JwtAuthenticationDefaults.AuthenticationScheme
            );
            if (result.None)
                return "none";
            return result.Succeeded ? "succeeded" : "failed";
        });
        app.MapGet("/token", [Authorize] async (HttpContext context) =>
            await context.GetTokenAsync("access_token") ?? "none"
        );
        app.MapGet("/challenges", async (HttpContext context) =>
        {
            context.Response.Headers.WWWAuthenticate = "Basic realm=\"legacy\"";
            await context.ChallengeAsync(JwtAuthenticationDefaults.AuthenticationScheme);
        });

        await app.StartAsync(cancellationToken);

        return new BearerTestHost(app, key, otherKey, time);
    }

    public async ValueTask<HttpResponseMessage> GetAsync(
        string path,
        string? token,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var client = App.GetTestClient();
        return await client.SendAsync(request, cancellationToken);
    }

    public async ValueTask<HttpResponseMessage> GetWithAuthorizationAsync(
        string path,
        IEnumerable<string> authorization,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.TryAddWithoutValidation("Authorization", authorization);

        using var client = App.GetTestClient();
        return await client.SendAsync(request, cancellationToken);
    }

    public ValueTask<string> IssueAsync(
        SecretKey signingKey,
        string algorithmName,
        string issuer,
        TimeSpan expiresIn,
        CancellationToken cancellationToken
    ) => IssueAsync(signingKey, algorithmName, issuer, expiresIn, null, cancellationToken);

    public async ValueTask<string> IssueAsync(
        SecretKey signingKey,
        string algorithmName,
        string issuer,
        TimeSpan expiresIn,
        IReadOnlyDictionary<string, object>? extraPayloadClaims,
        CancellationToken cancellationToken
    )
    {
        var algorithms = App.Services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm))
            throw new InvalidOperationException($"{algorithmName} is not registered.");

        var now = Time.GetUtcNow();
        var expires = now + expiresIn;
        var issuedAt = expires < now ? expires.AddMinutes(-10) : now;

        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = new JoseSigningCredentials(signingKey, algorithm),
            Issuer = issuer,
            Audiences = [Audience],
            IssuedAt = issuedAt,
            NotBefore = issuedAt,
            Expires = expires,
            SubjectClaims = [new Claim("sub", "alice")],
            ExtraPayloadClaims = extraPayloadClaims,
        };

        var jwtIssuer = App.Services.GetRequiredService<IJwtIssuer>();
        return await jwtIssuer.IssueAsync(parameters, cancellationToken);
    }

    public ValueTask<string> IssueAsync(CancellationToken cancellationToken) =>
        IssueAsync(Key, "HS256", Issuer, TimeSpan.FromMinutes(5), cancellationToken);

    public ValueTask<string> IssueAsync(
        IReadOnlyDictionary<string, object> extraPayloadClaims,
        CancellationToken cancellationToken
    ) =>
        IssueAsync(
            Key,
            "HS256",
            Issuer,
            TimeSpan.FromMinutes(5),
            extraPayloadClaims,
            cancellationToken
        );

    public async ValueTask DisposeAsync() => await App.DisposeAsync();
}
