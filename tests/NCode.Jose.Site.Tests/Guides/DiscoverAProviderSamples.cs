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
using NCode.Jwt.Issuance;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class DiscoverAProviderSamples
{
    private const string Metadata = """
        {
          "issuer": "https://issuer.example",
          "jwks_uri": "https://issuer.example/.well-known/jwks.json",
          "token_endpoint": "https://issuer.example/token",
          "claims_supported": ["sub", "email"]
        }
        """;

    private sealed class ProviderHandler(string keySet) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            var isMetadata =
                request.RequestUri?.AbsolutePath == "/.well-known/openid-configuration";
            var content = new StringContent(
                isMetadata ? Metadata : keySet,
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

    private static ServiceProvider CreateProvider(string? keySet = null)
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary()
            .AddProviderMetadataSource("issuer", options =>
                options.Issuer = "https://issuer.example"
            )
            .AddProviderMetadataSourceResolver();
        services
            .AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() =>
                new ProviderHandler(keySet ?? """{"keys":[]}""")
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
            .GetRequiredService<IJwtIssuer>()
            .IssueAsync(
                new JwtIssuanceParameters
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
    public async Task SiteProviderServicesSample_Runs()
    {
        var services = new ServiceCollection();

        // begin-snippet: SiteProviderServices
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        jose.AddDiscoveryLibrary()
            .AddProviderMetadataSource("issuer", options =>
                options.Issuer = "https://issuer.example"
            );
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var source = provider.GetRequiredKeyedService<IProviderMetadataSource>("issuer");
        Assert.Equal("https://issuer.example", source.Issuer);
    }

    [Fact]
    public async Task SiteProviderMetadataSample_Runs()
    {
        await using var provider = CreateProvider();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteProviderMetadata
        var source = provider.GetRequiredKeyedService<IProviderMetadataSource>("issuer");
        var metadata = await source.GetMetadataAsync(cancellationToken);
        var tokenEndpoint = metadata.TokenEndpoint;
        var listsClaims = metadata.Document.TryGetProperty(
            "claims_supported",
            out var claims
        );
        // end-snippet

        Assert.Equal("https://issuer.example/token", tokenEndpoint?.OriginalString);
        Assert.True(listsClaims);
        Assert.Equal(2, claims.GetArrayLength());
    }

    [Fact]
    public async Task SiteProviderValidateSample_Runs()
    {
        await using var seed = CreateProvider();
        var key = CreateSigningKey(seed);
        var keySet = Publish(seed, key);
        await using var provider = CreateProvider(keySet);
        var token = await IssueAsync(provider, key, CancellationToken.None);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteProviderValidate
        var source = provider.GetRequiredKeyedService<IProviderMetadataSource>("issuer");
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["ES256"],
        }
            .UseProviderMetadataSources(source)
            .ValidateIssuer(source.Issuer)
            .ValidateTokenLifetime();

        var result = await validator.ValidateAsync(token, parameters, cancellationToken);
        // end-snippet

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task SiteProviderRunTimeSample_Runs()
    {
        await using var provider = CreateProvider();
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteProviderRunTime
        var resolver = provider.GetRequiredService<IProviderMetadataSourceResolver>();
        var source = resolver.GetSource(
            "https://issuer.example",
            ProviderMetadataKinds.OpenIdConfiguration
        );
        var metadata = await source.GetMetadataAsync(cancellationToken);
        // end-snippet

        Assert.Same(
            source,
            resolver.GetSource(source.Issuer, ProviderMetadataKinds.OpenIdConfiguration)
        );
        Assert.Equal(
            "https://issuer.example/token",
            metadata.TokenEndpoint?.OriginalString
        );
    }

    [Fact]
    public async Task SiteProviderAddressSample_Runs()
    {
        var services = new ServiceCollection();
        var discovery = services
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddDiscoveryLibrary();

        // begin-snippet: SiteProviderAddress
        discovery
            .AddProviderMetadataSource("authorization-server", options =>
            {
                options.Issuer = "https://as.example/tenant";
                options.Kind = ProviderMetadataKinds.OAuthAuthorizationServer;
            })
            .AddProviderMetadataSource("elsewhere", options =>
            {
                options.Issuer = "https://issuer.example";
                options.MetadataAddress = "https://metadata.example/issuer.json";
            });
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        startupValidator.Validate();
    }

    [Fact]
    public async Task SiteProviderLoopbackHttpSample_Runs()
    {
        var services = new ServiceCollection();
        var discovery = services
            .AddSecretsLibrary()
            .AddJoseLibrary()
            .AddDiscoveryLibrary();

        // begin-snippet: SiteProviderLoopbackHttp
        discovery.AddProviderMetadataSource("test-provider", options =>
        {
            options.Issuer = "http://localhost:5000";
            options.AllowPrivateNetwork = true;
            options.AllowLoopbackHttp = true;
        });
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();
        var source = provider.GetRequiredKeyedService<IProviderMetadataSource>(
            "test-provider"
        );

        startupValidator.Validate();
        Assert.Equal("http://localhost:5000", source.Issuer);
    }
}
