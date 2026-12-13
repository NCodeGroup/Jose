// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Discovery;
using NCode.Jose.JsonWebKeys;
using NCode.Jwt;
using NCode.Jwt.Encoding;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class FetchARemoteKeySetSamples
{
    private const string Address = "https://issuer.example/.well-known/jwks.json";

    private sealed class KeySetHandler(string keySet) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            var content = new StringContent(keySet, SecureEncoding.UTF8);
            content.Headers.ContentType = new MediaTypeHeaderValue(
                "application/jwk-set+json"
            );
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = content,
            };
            return Task.FromResult(response);
        }
    }

    private static ServiceProvider CreateProvider(string? keySet = null)
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary()
            .AddJsonWebKeySetSource("issuer", options => options.Address = Address);
        services
            .AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() =>
                new KeySetHandler(keySet ?? """{"keys":[]}""")
            );
        return services.BuildServiceProvider();
    }

    private static SecretKey CreateSigningKey(ServiceProvider provider)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = "key-1", Algorithm = "ES256" }, ecdsa);
    }

    private static string Publish(ServiceProvider provider, SecretKey key)
    {
        var catalog = provider.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        Assert.True(catalog.TryGet(key.KeyType, out var projection));
        var publicKey = projection.ExportPublicKey(key);
        Assert.NotNull(publicKey);
        return $$"""{"keys":[{{publicKey.ToJsonString()}}]}""";
    }

    private static ValueTask<string> IssueAsync(
        ServiceProvider provider,
        SecretKey key,
        CancellationToken cancellationToken
    )
    {
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;
        if (!algorithms.TryGetSignatureAlgorithm("ES256", out var es256))
            Assert.Fail("ES256 is not registered.");
        var now = TimeProvider.System.GetUtcNow();
        return provider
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

    [Fact]
    public async Task SiteDiscoveryServicesSample_Runs()
    {
        var services = new ServiceCollection();

        // begin-snippet: SiteDiscoveryServices
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary()
            .AddJsonWebKeySetSource("issuer", options =>
                options.Address = "https://issuer.example/.well-known/jwks.json"
            );
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
        Assert.NotNull(source);
    }

    [Fact]
    public async Task SiteDiscoveryValidateSample_Runs()
    {
        await using var seed = CreateProvider();
        var key = CreateSigningKey(seed);
        var keySet = Publish(seed, key);
        await using var provider = CreateProvider(keySet);
        var token = await IssueAsync(provider, key, CancellationToken.None);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteDiscoveryValidate
        var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseJsonWebKeySetSource(source)
            .ValidateIssuer("https://issuer.example")
            .ValidateTokenLifeTime();

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        // end-snippet

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task SiteDiscoveryOptionsSample_Runs()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();

        // begin-snippet: SiteDiscoveryOptions
        jose.AddDiscoveryLibrary(options =>
        {
            options.TotalTimeout = TimeSpan.FromSeconds(10);
            options.MaximumLifetime = TimeSpan.FromHours(6);
            options.StaleLifetime = TimeSpan.Zero;
        });
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        startupValidator.Validate();
    }

    [Fact]
    public async Task SiteDiscoveryFailureCodeSample_Runs()
    {
        await using var seed = CreateProvider();
        var key = CreateSigningKey(seed);
        await using var provider = CreateProvider("not a key set");
        var token = await IssueAsync(provider, key, CancellationToken.None);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseJsonWebKeySetSource(source)
            .ValidateIssuer("https://issuer.example")
            .ValidateTokenLifeTime();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteDiscoveryFailureCode
        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        var outage = result.Exception?.InnerException is DiscoveryException;
        var status =
            result.IsValid ? 200
            : outage ? 503
            : 401;
        // end-snippet

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, result.FailureCode);
        Assert.Equal(503, status);
    }
}
