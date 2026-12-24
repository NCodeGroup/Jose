// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP.Http;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class SendDPoPProofsSamples
{
    private static HttpRequestOptionsKey<SecretKey> TenantKeyOption { get; } =
        new("tenant-dpop-key");

    private sealed class NonceServerHandler : HttpMessageHandler
    {
        public List<string?> Proofs { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            var proof = request.Headers.TryGetValues("DPoP", out var values)
                ? values.Single()
                : null;
            Proofs.Add(proof);

            if (Proofs.Count > 1)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));

            var response = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            response.Headers.TryAddWithoutValidation(
                "WWW-Authenticate",
                "DPoP error=\"use_dpop_nonce\""
            );
            response.Headers.TryAddWithoutValidation("DPoP-Nonce", "n-1");
            return Task.FromResult(response);
        }
    }

    private static ServiceProvider CreateSeed()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    private static SecretKey CreateDPoPKey(ServiceProvider seed)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return seed.GetRequiredService<ISecretKeyFactory>()
            .CreateEcc(new KeyMetadata { KeyId = "dpop-1", Algorithm = "ES256" }, ecdsa);
    }

    private static ServiceProvider CreateProvider(
        SecretKey dpopKey,
        NonceServerHandler server
    )
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("orders", client =>
                client.BaseAddress = new Uri("https://api.example/")
            )
            .ConfigurePrimaryHttpMessageHandler(() => server)
            .AddDPoPProofs(jose, provider =>
            {
                var algorithms = provider
                    .GetRequiredService<IAlgorithmCollectionProvider>()
                    .Collection;
                if (
                    !algorithms.TryGetSignatureAlgorithm(
                        AlgorithmNames.DigitalSignature.EcdsaSha256,
                        out var es256
                    )
                )
                    throw new InvalidOperationException("ES256 is not registered.");
                return new JoseSigningCredentials(dpopKey, es256);
            });
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task SiteDPoPClientSample_Runs()
    {
        await using var seed = CreateSeed();
        var dpopKey = CreateDPoPKey(seed);
        var services = new ServiceCollection();

        // begin-snippet: SiteDPoPClient
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("orders", client =>
                client.BaseAddress = new Uri("https://api.example/")
            )
            .AddDPoPProofs(jose, provider =>
            {
                var algorithms = provider
                    .GetRequiredService<IAlgorithmCollectionProvider>()
                    .Collection;
                if (
                    !algorithms.TryGetSignatureAlgorithm(
                        AlgorithmNames.DigitalSignature.EcdsaSha256,
                        out var es256
                    )
                )
                    throw new InvalidOperationException("ES256 is not registered.");
                return new JoseSigningCredentials(dpopKey, es256);
            });
        // end-snippet

        await using var provider = services.BuildServiceProvider();
        var client = provider
            .GetRequiredService<IHttpClientFactory>()
            .CreateClient("orders");

        Assert.Equal(new Uri("https://api.example/"), client.BaseAddress);
    }

    [Fact]
    public async Task SiteDPoPRequestSample_Runs()
    {
        await using var seed = CreateSeed();
        var dpopKey = CreateDPoPKey(seed);
        var server = new NonceServerHandler();
        await using var provider = CreateProvider(dpopKey, server);
        var httpClientFactory = provider.GetRequiredService<IHttpClientFactory>();
        const string accessToken = "access-token-1";
        var cancellationToken = CancellationToken.None;

        // begin-snippet: SiteDPoPRequest
        var client = httpClientFactory.CreateClient("orders");
        using var request = new HttpRequestMessage(HttpMethod.Get, "orders");
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "DPoP",
            accessToken
        );
        using var response = await client.SendAsync(request, cancellationToken);
        // end-snippet

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, server.Proofs.Count);
        Assert.All(server.Proofs, proof => Assert.False(string.IsNullOrEmpty(proof)));
        Assert.NotEqual(server.Proofs[0], server.Proofs[1]);
    }

    [Fact]
    public async Task SiteDPoPPerRequestKeySample_Runs()
    {
        await using var seed = CreateSeed();
        var tenantKey = CreateDPoPKey(seed);
        var server = new NonceServerHandler();
        var services = new ServiceCollection();

        // begin-snippet: SiteDPoPPerRequestKey
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("tenants")
            .AddDPoPProofs(jose, (provider, request, cancellationToken) =>
            {
                if (!request.Options.TryGetValue(TenantKeyOption, out var key))
                    throw new InvalidOperationException("The request names no DPoP key.");
                var algorithms = provider
                    .GetRequiredService<IAlgorithmCollectionProvider>()
                    .Collection;
                if (
                    !algorithms.TryGetSignatureAlgorithm(
                        AlgorithmNames.DigitalSignature.EcdsaSha256,
                        out var es256
                    )
                )
                    throw new InvalidOperationException("ES256 is not registered.");
                var credentials = new JoseSigningCredentials(key, es256);
                return ValueTask.FromResult(credentials);
            });
        // end-snippet
        services
            .AddHttpClient("tenants")
            .ConfigurePrimaryHttpMessageHandler(() => server);

        await using var provider = services.BuildServiceProvider();
        var client = provider
            .GetRequiredService<IHttpClientFactory>()
            .CreateClient("tenants");
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "https://api.example/orders"
        );
        request.Options.Set(TenantKeyOption, tenantKey);
        using var response = await client.SendAsync(request, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, server.Proofs.Count);
    }
}
