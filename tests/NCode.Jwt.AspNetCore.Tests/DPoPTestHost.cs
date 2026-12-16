// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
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
using NCode.Jose.DPoP;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// The host the DPoP authentication tests run against: the DPoP scheme beside the JWT bearer scheme on a TestHost
/// server with a few endpoints, and two ES256 keys that sign proofs.
/// </summary>
internal sealed class DPoPTestHost(
    WebApplication app,
    SecretKey key,
    JoseSigningCredentials proofCredentials,
    JoseSigningCredentials otherProofCredentials
) : IAsyncDisposable
{
    public const string Issuer = "https://issuer.example";

    public const string Audience = "https://api.example";

    public const string BaseUri = "http://localhost";

    public static DateTimeOffset StartTime { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public WebApplication App { get; } = app;

    public SecretKey Key { get; } = key;

    public JoseSigningCredentials ProofCredentials { get; } = proofCredentials;

    public JoseSigningCredentials OtherProofCredentials { get; } = otherProofCredentials;

    public static ValueTask<DPoPTestHost> StartAsync(
        Action<DPoPAuthenticationOptions> configure,
        CancellationToken cancellationToken
    ) => StartAsync(configure, static _ => { }, cancellationToken);

    public static async ValueTask<DPoPTestHost> StartAsync(
        Action<DPoPAuthenticationOptions> configure,
        Action<IServiceCollection> configureServices,
        CancellationToken cancellationToken
    )
    {
        SecretKey? key = null;

        void StatePolicy(JwtValidationParameters parameters)
        {
            parameters.ValidSignatureAlgorithms = ["HS256"];
            parameters.UseValidationKeys([
                key ?? throw new InvalidOperationException("The key is not made yet."),
            ]);
            parameters.ValidateIssuer(Issuer);
            parameters.ValidateAudience(Audience);
            parameters.ValidateTokenLifetime();
        }

        var builder = WebApplication.CreateSlimBuilder();
        var time = new FakeTimeProvider(StartTime);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.Logging.AddProvider(NullLoggerProvider.Instance);
        builder.WebHost.UseTestServer();

        var jwt = builder.Services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        builder
            .Services.AddAuthentication(DPoPAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, options => StatePolicy(options.ValidationParameters))
            .AddDPoPAuthentication(jwt, options =>
            {
                StatePolicy(options.ValidationParameters);
                options.ProofAlgorithms = ["ES256"];
                configure(options);
            });
        builder.Services.AddAuthorization();
        configureServices(builder.Services);

        var app = builder.Build();

        var keyFactory = app.Services.GetRequiredService<ISecretKeyFactory>();
        key = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-1" },
            RandomNumberGenerator.GetBytes(64)
        );
        var proofCredentials = CreateCredentials(app.Services, "dpop-1");
        var otherProofCredentials = CreateCredentials(app.Services, "dpop-2");

        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/orders", [Authorize] (ClaimsPrincipal user) => user.FindFirst("sub")?.Value);
        app.MapPost("/orders", [Authorize] (ClaimsPrincipal user) => user.FindFirst("sub")?.Value);
        app.MapGet("/admin", [Authorize(Roles = "admin")] () => "admin");
        app.MapGet(
            "/both",
            [Authorize(AuthenticationSchemes = "Bearer,DPoP")]
            (ClaimsPrincipal user) => user.FindFirst("sub")?.Value
        );
        app.MapGet(
            "/dpop-first",
            [Authorize(AuthenticationSchemes = "DPoP,Bearer")]
            (ClaimsPrincipal user) => user.FindFirst("sub")?.Value
        );
        app.MapGet("/token", [Authorize] async (HttpContext context) =>
        {
            var token = await context.GetTokenAsync(
                DPoPAuthenticationDefaults.AuthenticationScheme,
                "access_token"
            );
            return token ?? "none";
        });
        app.MapGet("/result", async (HttpContext context) =>
        {
            var result = await context.AuthenticateAsync(
                DPoPAuthenticationDefaults.AuthenticationScheme
            );
            if (result.None)
                return "none";
            return result.Succeeded ? "succeeded" : "failed";
        });

        await app.StartAsync(cancellationToken);

        return new DPoPTestHost(app, key, proofCredentials, otherProofCredentials);
    }

    private static JoseSigningCredentials CreateCredentials(IServiceProvider services, string keyId)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var proofKey = services
            .GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = keyId, Algorithm = "ES256" }, ecdsa);
        var algorithms = services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            throw new InvalidOperationException("ES256 is not registered.");
        return new JoseSigningCredentials(proofKey, es256);
    }

    public async ValueTask<string> CreateProofAsync(
        JoseSigningCredentials credentials,
        HttpMethod method,
        string path,
        string? accessToken,
        string? nonce,
        CancellationToken cancellationToken
    )
    {
        var options = new DPoPProofCreationParameters
        {
            SigningCredentials = credentials,
            HttpMethod = method.Method,
            HttpUri = BaseUri + path,
            AccessToken = accessToken,
            Nonce = nonce,
        };
        var proofService = App.Services.GetRequiredService<IDPoPProofService>();
        return await proofService.CreateProofAsync(options, cancellationToken);
    }

    public async ValueTask<string> GetThumbprintAsync(
        JoseSigningCredentials credentials,
        CancellationToken cancellationToken
    )
    {
        var proof = await CreateProofAsync(
            credentials,
            HttpMethod.Get,
            "/",
            null,
            null,
            cancellationToken
        );
        var parameters = new DPoPProofValidationParameters
        {
            HttpMethod = HttpMethod.Get.Method,
            HttpUri = BaseUri + "/",
            AllowedAlgorithms = ["ES256"],
            Lifetime = TimeSpan.FromMinutes(5),
        };
        var proofService = App.Services.GetRequiredService<IDPoPProofService>();
        var validation = proofService.ValidateProof(proof, parameters);
        if (!validation.IsValid)
            throw new InvalidOperationException(validation.FailureReason);

        return validation.Proof.JwkThumbprint;
    }

    public ValueTask<string> IssueAsync(
        string? jkt,
        TimeSpan expiresIn,
        CancellationToken cancellationToken
    ) => IssueAsync(jkt, expiresIn, null, null, cancellationToken);

    public ValueTask<string> IssueAsync(
        string? jkt,
        string jti,
        CancellationToken cancellationToken
    ) => IssueAsync(jkt, TimeSpan.FromMinutes(5), jti, null, cancellationToken);

    public ValueTask<string> IssueAsync(
        string? jkt,
        IReadOnlyDictionary<string, object> claims,
        CancellationToken cancellationToken
    ) => IssueAsync(jkt, TimeSpan.FromMinutes(5), null, claims, cancellationToken);

    private async ValueTask<string> IssueAsync(
        string? jkt,
        TimeSpan expiresIn,
        string? jti,
        IReadOnlyDictionary<string, object>? claims,
        CancellationToken cancellationToken
    )
    {
        const string algorithmName = "HS256";
        var algorithms = App.Services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm(algorithmName, out var algorithm))
            throw new InvalidOperationException($"{algorithmName} is not registered.");

        var time = App.Services.GetRequiredService<TimeProvider>();
        var now = time.GetUtcNow();
        var expires = now + expiresIn;
        var issuedAt = expires < now ? expires.AddMinutes(-10) : now;

        var extraPayloadClaims = new Dictionary<string, object>();
        if (jkt is not null)
            extraPayloadClaims["cnf"] = JsonElement.Parse($$"""{"jkt":"{{jkt}}"}""");

        if (jti is not null)
            extraPayloadClaims["jti"] = jti;

        if (claims is not null)
        {
            foreach (var (name, value) in claims)
                extraPayloadClaims[name] = value;
        }

        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = new JoseSigningCredentials(Key, algorithm),
            Issuer = Issuer,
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

    public ValueTask<string> IssueAsync(string? jkt, CancellationToken cancellationToken) =>
        IssueAsync(jkt, TimeSpan.FromMinutes(5), cancellationToken);

    public async ValueTask<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        string? authorization,
        IEnumerable<string> proofs,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(method, path);
        if (authorization is not null)
            request.Headers.TryAddWithoutValidation("Authorization", authorization);

        foreach (var proof in proofs)
            request.Headers.TryAddWithoutValidation("DPoP", proof);

        using var client = App.GetTestClient();
        return await client.SendAsync(request, cancellationToken);
    }

    public async ValueTask DisposeAsync() => await App.DisposeAsync();
}
