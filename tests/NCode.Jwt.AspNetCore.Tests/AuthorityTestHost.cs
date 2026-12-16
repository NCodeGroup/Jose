// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Tests;

/// <summary>
/// The host the authority tests run against: the JWT bearer scheme bound to the provider metadata source of one
/// authority on a TestHost server, whose provider is a fake that serves its metadata and key set from memory.
/// </summary>
internal sealed class AuthorityTestHost : IAsyncDisposable
{
    public const string Authority = "https://issuer.example";

    public const string Audience = "https://api.example";

    public const string SourceName = "authority";

    public static DateTimeOffset StartTime { get; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private AuthorityTestHost(WebApplication app, FakeProvider provider, FakeTimeProvider time)
    {
        App = app;
        Provider = provider;
        Time = time;
    }

    public WebApplication App { get; }

    public FakeTimeProvider Time { get; }

    private FakeProvider Provider { get; }

    public static async ValueTask<AuthorityTestHost> StartAsync(
        Action<JwtAuthenticationOptions> configure,
        CancellationToken cancellationToken
    )
    {
        var provider = new FakeProvider();
        var builder = WebApplication.CreateSlimBuilder();
        var time = new FakeTimeProvider(StartTime);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.WebHost.UseTestServer();

        var jose = builder.Services.AddSecretsLibrary().AddJoseLibrary();
        var jwt = jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary(options => options.RetryDelay = TimeSpan.Zero)
            .AddProviderMetadataSource(SourceName, options => options.Issuer = Authority);
        builder
            .Services.AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() => provider);
        builder
            .Services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
            .AddJwtAuthentication(jwt, (options, services) =>
            {
                var authority = services.GetRequiredKeyedService<IProviderMetadataSource>(
                    SourceName
                );
                options.ValidationParameters.ValidSignatureAlgorithms = ["ES256"];
                options.ValidationParameters.UseProviderMetadataSources(authority);
                options.ValidationParameters.ValidateIssuer(Authority);
                options.ValidationParameters.ValidateAudience(Audience);
                options.ValidationParameters.ValidateTokenLifetime();
                configure(options);
            });
        builder.Services.AddAuthorization();

        var app = builder.Build();

        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/orders", [Authorize] (ClaimsPrincipal user) => user.FindFirst("sub")?.Value);

        await app.StartAsync(cancellationToken);

        return new AuthorityTestHost(app, provider, time);
    }

    public SecretKey CreateKey(string keyId)
    {
        var factory = App.Services.GetRequiredService<ISecretKeyFactory>();
        var metadata = new KeyMetadata { KeyId = keyId, Algorithm = "ES256" };
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return factory.CreateEcc(metadata, ecdsa);
    }

    public void Publish(params IEnumerable<SecretKey> keys)
    {
        var catalog = App.Services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var members = new List<string>();
        foreach (var key in keys)
        {
            Assert.True(catalog.TryGet(key.KeyType, out var projection));
            var publicKey = projection.ExportPublicKey(key);
            Assert.NotNull(publicKey);
            members.Add(publicKey.ToJsonString());
        }

        Provider.KeySet = $$"""{"keys":[{{string.Join(",", members)}}]}""";
    }

    public void ServeIssuer(string issuer) => Provider.Issuer = issuer;

    public void MakeUnreachable() => Provider.Unreachable = true;

    public async ValueTask<string> IssueAsync(
        SecretKey signingKey,
        string issuer,
        string audience,
        CancellationToken cancellationToken
    )
    {
        var algorithms = App.Services.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var algorithm))
            throw new InvalidOperationException("ES256 is not registered.");

        var now = Time.GetUtcNow();
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = new JoseSigningCredentials(signingKey, algorithm),
            Issuer = issuer,
            Audiences = [audience],
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            SubjectClaims = [new Claim("sub", "alice")],
        };

        var jwtIssuer = App.Services.GetRequiredService<IJwtIssuer>();
        return await jwtIssuer.IssueAsync(parameters, cancellationToken);
    }

    public ValueTask<string> IssueAsync(
        SecretKey signingKey,
        CancellationToken cancellationToken
    ) => IssueAsync(signingKey, Authority, Audience, cancellationToken);

    public async ValueTask<HttpResponseMessage> GetAsync(
        string path,
        string token,
        CancellationToken cancellationToken
    )
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var client = App.GetTestClient();
        return await client.SendAsync(request, cancellationToken);
    }

    public async ValueTask DisposeAsync() => await App.DisposeAsync();

    /// <summary>
    /// The fake provider: it serves its metadata at the authority's well-known address and its key set at the
    /// <c>jwks_uri</c> the metadata names, or fails every request while it is unreachable.
    /// </summary>
    private sealed class FakeProvider : HttpMessageHandler
    {
        private const string JwksUri = "https://issuer.example/jwks";

        public string Issuer { get; set; } = Authority;

        public string KeySet { get; set; } = """{"keys":[]}""";

        public bool Unreachable { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            if (Unreachable)
                throw new HttpRequestException("The provider is unreachable.");

            var isKeySet = request.RequestUri?.AbsoluteUri == JwksUri;
            var json = isKeySet ? KeySet : $$"""{"issuer":"{{Issuer}}","jwks_uri":"{{JwksUri}}"}""";
            var content = new StringContent(json, SecureEncoding.UTF8);
            content.Headers.ContentType = new MediaTypeHeaderValue(
                isKeySet ? "application/jwk-set+json" : "application/json"
            );
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
            return Task.FromResult(response);
        }
    }
}
