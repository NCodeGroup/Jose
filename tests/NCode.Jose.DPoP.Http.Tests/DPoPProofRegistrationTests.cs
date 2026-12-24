// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Credentials;
using NCode.Jose.DPoP.Http.Nonces;
using NCode.Secrets;

namespace NCode.Jose.DPoP.Http.Tests;

/// <summary>
/// Provides unit tests for the <see cref="DPoPProofRegistration"/> class.
/// </summary>
public class DPoPProofRegistrationTests
{
    /// <summary>
    /// The URI of the orders endpoint that the tests send to.
    /// </summary>
    private const string OrdersUri = "https://api.example/orders";

    /// <summary>
    /// Creates a response with the status <c>200</c>, and a <c>DPoP-Nonce</c> header when a nonce is given.
    /// </summary>
    private static HttpResponseMessage Answer(string? nonce = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK);
        if (nonce is not null)
        {
            response.Headers.TryAddWithoutValidation("DPoP-Nonce", nonce);
        }

        return response;
    }

    #region AddDPoPProofs Tests

    [Fact]
    public async Task AddDPoPProofs_WhenTheClientSends_AddsAProof()
    {
        using var inner = new FakeInnerHandler();
        using var answer = Answer();
        inner.Enqueue(answer);

        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("orders")
            .ConfigurePrimaryHttpMessageHandler(() => inner)
            .AddDPoPProofs(jose, DPoPTestServices.CreateCredentials);
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        using var client = factory.CreateClient("orders");
        using var response = await client.GetAsync(OrdersUri, CancellationToken.None);

        var sent = Assert.Single(inner.Requests);
        var proof = Assert.Single(sent.Proofs);
        var validated = DPoPTestServices.ValidateProof(provider, proof, "GET", OrdersUri);
        Assert.Null(validated.Nonce);
    }

    [Fact]
    public async Task AddDPoPProofs_WhenAnAnswerSuppliesANonce_KeepsItInTheRegisteredStore()
    {
        using var inner = new FakeInnerHandler();
        using var answer = Answer("n-1");
        inner.Enqueue(answer);

        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("orders")
            .ConfigurePrimaryHttpMessageHandler(() => inner)
            .AddDPoPProofs(jose, DPoPTestServices.CreateCredentials);
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        using var client = factory.CreateClient("orders");
        using var response = await client.GetAsync(OrdersUri, CancellationToken.None);

        var store = provider.GetRequiredService<DPoPNonceStore>();
        var key = new DPoPNonceKey("orders", "https://api.example:443");
        Assert.Equal("n-1", store.GetNonce(key));
    }

    [Fact]
    public async Task AddDPoPProofs_WhenTheFactoryCreatesTwoClients_CallsTheCredentialsOnce()
    {
        using var inner = new FakeInnerHandler();

        var calls = 0;
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("orders")
            .ConfigurePrimaryHttpMessageHandler(() => inner)
            .AddDPoPProofs(jose, handlerServices =>
            {
                calls++;
                return DPoPTestServices.CreateCredentials(handlerServices);
            });
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        using var firstClient = factory.CreateClient("orders");
        using var secondClient = factory.CreateClient("orders");

        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task AddDPoPProofs_WhenTwoClientsCallOneOrigin_KeepsTheirNoncesApart()
    {
        using var inner = new FakeInnerHandler();
        using var first = Answer("n-1");
        using var second = Answer();
        inner.Enqueue(first);
        inner.Enqueue(second);

        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        foreach (var name in new[] { "orders", "billing" })
        {
            services
                .AddHttpClient(name)
                .ConfigurePrimaryHttpMessageHandler(() => inner)
                .AddDPoPProofs(jose, DPoPTestServices.CreateCredentials);
        }

        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        using var ordersClient = factory.CreateClient("orders");
        using var ordersResponse = await ordersClient.GetAsync(OrdersUri, CancellationToken.None);
        using var billingClient = factory.CreateClient("billing");
        using var billingResponse = await billingClient.GetAsync(OrdersUri, CancellationToken.None);

        Assert.Equal(2, inner.Requests.Count);
        var billingProof = DPoPTestServices.ValidateProof(
            provider,
            Assert.Single(inner.Requests[1].Proofs),
            "GET",
            OrdersUri
        );
        Assert.Null(billingProof.Nonce);
    }

    [Fact]
    public void AddDPoPProofs_WhenTheBuilderIsNull_Throws()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            ((IHttpClientBuilder)null!).AddDPoPProofs(jose, DPoPTestServices.CreateCredentials)
        );

        Assert.Equal("builder", exception.ParamName);
    }

    [Fact]
    public void AddDPoPProofs_WhenJoseIsNull_Throws()
    {
        var services = new ServiceCollection();
        var builder = services.AddHttpClient("orders");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPProofs(null!, DPoPTestServices.CreateCredentials)
        );

        Assert.Equal("jose", exception.ParamName);
    }

    [Fact]
    public void AddDPoPProofs_WhenTheCredentialsAreNull_Throws()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        var builder = services.AddHttpClient("orders");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPProofs(jose, (Func<IServiceProvider, JoseSigningCredentials>)null!)
        );

        Assert.Equal("signingCredentials", exception.ParamName);
    }

    [Fact]
    public async Task AddDPoPProofs_WhenAResolverIsGiven_SignsEachRequestWithItsCredentials()
    {
        using var inner = new FakeInnerHandler();
        using var first = Answer();
        using var second = Answer();
        inner.Enqueue(first);
        inner.Enqueue(second);

        var resolved = new List<string>();
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("orders")
            .ConfigurePrimaryHttpMessageHandler(() => inner)
            .AddDPoPProofs(jose, (handlerServices, request, _) =>
            {
                var credentials = DPoPTestServices.CreateCredentials(handlerServices);
                resolved.Add(request.RequestUri!.AbsoluteUri);
                return ValueTask.FromResult(credentials);
            });
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        using var client = factory.CreateClient("orders");
        using var firstResponse = await client.GetAsync(OrdersUri, CancellationToken.None);
        using var secondResponse = await client.GetAsync(
            "https://api.example/items",
            CancellationToken.None
        );

        Assert.Equal(2, inner.Requests.Count);
        Assert.Equal(["https://api.example/orders", "https://api.example/items"], resolved);
        var firstProof = DPoPTestServices.ValidateProof(
            provider,
            Assert.Single(inner.Requests[0].Proofs),
            "GET",
            OrdersUri
        );
        var secondProof = DPoPTestServices.ValidateProof(
            provider,
            Assert.Single(inner.Requests[1].Proofs),
            "GET",
            "https://api.example/items"
        );
        Assert.NotEqual(firstProof.JwkThumbprint, secondProof.JwkThumbprint);
    }

    [Fact]
    public async Task AddDPoPProofs_WhenAResolverIsGivenAndTheServerAsksForANonce_RetriesOnceWithTheSameKey()
    {
        using var inner = new FakeInnerHandler();
        using var refused = new HttpResponseMessage(HttpStatusCode.Unauthorized);
        refused.Headers.TryAddWithoutValidation("DPoP-Nonce", "n-1");
        refused.Headers.TryAddWithoutValidation(
            "WWW-Authenticate",
            "DPoP error=\"use_dpop_nonce\""
        );
        using var accepted = Answer();
        inner.Enqueue(refused);
        inner.Enqueue(accepted);

        var calls = 0;
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient("orders")
            .ConfigurePrimaryHttpMessageHandler(() => inner)
            .AddDPoPProofs(jose, (handlerServices, _, _) =>
            {
                calls++;
                var credentials = DPoPTestServices.CreateCredentials(handlerServices);
                return ValueTask.FromResult(credentials);
            });
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        using var client = factory.CreateClient("orders");
        using var response = await client.GetAsync(OrdersUri, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, calls);
        Assert.Equal(2, inner.Requests.Count);
        var firstProof = DPoPTestServices.ValidateProof(
            provider,
            Assert.Single(inner.Requests[0].Proofs),
            "GET",
            OrdersUri
        );
        var secondProof = DPoPTestServices.ValidateProof(
            provider,
            Assert.Single(inner.Requests[1].Proofs),
            "GET",
            OrdersUri
        );
        Assert.Null(firstProof.Nonce);
        Assert.Equal("n-1", secondProof.Nonce);
        Assert.Equal(firstProof.JwkThumbprint, secondProof.JwkThumbprint);
    }

    [Fact]
    public void AddDPoPProofs_WhenTheResolverIsNull_Throws()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        var builder = services.AddHttpClient("orders");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPProofs(
                jose,
                (Func<
                    IServiceProvider,
                    HttpRequestMessage,
                    CancellationToken,
                    ValueTask<JoseSigningCredentials>
                >)
                    null!
            )
        );

        Assert.Equal("signingCredentialsResolver", exception.ParamName);
    }

    #endregion
}
