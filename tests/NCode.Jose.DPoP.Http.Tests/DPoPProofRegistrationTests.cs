// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using Microsoft.Extensions.DependencyInjection;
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
    public async Task AddDPoPProofs_WhenTheClientSends_AddsAProofAndCallsTheCredentialsOncePerHandler()
    {
        using var inner = new FakeInnerHandler();
        using var first = Answer("n-1");
        using var second = Answer();
        inner.Enqueue(first);
        inner.Enqueue(second);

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
        using var firstResponse = await firstClient.GetAsync(OrdersUri, CancellationToken.None);
        using var secondClient = factory.CreateClient("orders");
        using var secondResponse = await secondClient.GetAsync(OrdersUri, CancellationToken.None);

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
        var store = provider.GetRequiredService<DPoPNonceStore>();
        var key = new DPoPNonceKey("orders", "https://api.example:443");
        Assert.Equal("n-1", store.GetNonce(key));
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
    public void AddDPoPProofs_WhenAnArgumentIsNull_Throws()
    {
        var services = new ServiceCollection();
        var jose = services.AddSecretsLibrary().AddJoseLibrary();
        var builder = services.AddHttpClient("orders");

        var noBuilder = Assert.Throws<ArgumentNullException>(() =>
            ((IHttpClientBuilder)null!).AddDPoPProofs(jose, DPoPTestServices.CreateCredentials)
        );
        var noJose = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPProofs(null!, DPoPTestServices.CreateCredentials)
        );
        var noCredentials = Assert.Throws<ArgumentNullException>(() =>
            builder.AddDPoPProofs(jose, null!)
        );

        Assert.Equal("builder", noBuilder.ParamName);
        Assert.Equal("jose", noJose.ParamName);
        Assert.Equal("signingCredentials", noCredentials.ParamName);
    }

    #endregion
}
