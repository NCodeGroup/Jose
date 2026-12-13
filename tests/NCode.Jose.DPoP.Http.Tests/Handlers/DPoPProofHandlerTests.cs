// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.DPoP.Http.Handlers;
using NCode.Jose.DPoP.Http.Nonces;

namespace NCode.Jose.DPoP.Http.Tests.Handlers;

/// <summary>
/// Provides unit tests for the <see cref="DPoPProofHandler"/> class, with a fake inner handler.
/// </summary>
public class DPoPProofHandlerTests
{
    /// <summary>
    /// The URI of the orders endpoint that most tests send to.
    /// </summary>
    private const string OrdersUri = "https://api.example/orders";

    /// <summary>
    /// Creates an invoker over a handler for the client <c>orders</c> that sends to the fake inner handler.
    /// </summary>
    private static HttpMessageInvoker CreateInvoker(
        IServiceProvider services,
        DPoPNonceStore store,
        FakeInnerHandler inner
    )
    {
        var proofService = services.GetRequiredService<IDPoPProofService>();
        var credentials = DPoPTestServices.CreateCredentials(services);
        var handler = new DPoPProofHandler(proofService, store, "orders", credentials)
        {
            InnerHandler = inner,
        };
        return new HttpMessageInvoker(handler);
    }

    /// <summary>
    /// Creates a response with a status, and a <c>DPoP-Nonce</c> header when a nonce is given.
    /// </summary>
    private static HttpResponseMessage Answer(HttpStatusCode status, string? nonce = null)
    {
        var response = new HttpResponseMessage(status);
        if (nonce is not null)
        {
            response.Headers.TryAddWithoutValidation("DPoP-Nonce", nonce);
        }

        return response;
    }

    /// <summary>
    /// Creates a request, with an <c>Authorization</c> header when one is given.
    /// </summary>
    private static HttpRequestMessage CreateRequest(
        HttpMethod method,
        string uri,
        HttpContent? content = null,
        string? authorization = null
    )
    {
        var request = new HttpRequestMessage(method, uri) { Content = content };
        if (authorization is not null)
        {
            request.Headers.Authorization = AuthenticationHeaderValue.Parse(authorization);
        }

        return request;
    }

    #region SendAsync Tests

    [Fact]
    public async Task SendAsync_WhenTheFirstRequest_SendsOneProofOfItsMethodAndUri()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var answer = Answer(HttpStatusCode.OK);
        inner.Enqueue(answer);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri + "?page=2");

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(answer, response);
        var sent = Assert.Single(inner.Requests);
        var proof = Assert.Single(sent.Proofs);
        var validated = DPoPTestServices.ValidateProof(services, proof, "GET", OrdersUri);
        Assert.Null(validated.Nonce);
        Assert.False(DPoPTestServices.ReadPayload(proof).TryGetProperty("ath", out _));
    }

    [Fact]
    public async Task SendAsync_WhenTheAuthorizationIsDPoP_BindsTheProofToTheToken()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var answer = Answer(HttpStatusCode.OK);
        inner.Enqueue(answer);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Post, OrdersUri, authorization: "dpop at-1");

        await invoker.SendAsync(request, CancellationToken.None);

        var sent = Assert.Single(inner.Requests);
        var proof = Assert.Single(sent.Proofs);
        DPoPTestServices.ValidateProof(services, proof, "POST", OrdersUri, "at-1");
        Assert.Equal("dpop at-1", sent.Authorization);
    }

    [Fact]
    public async Task SendAsync_WhenTheAuthorizationIsBearer_SendsNoTokenHash()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var answer = Answer(HttpStatusCode.OK);
        inner.Enqueue(answer);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri, authorization: "Bearer at-1");

        await invoker.SendAsync(request, CancellationToken.None);

        var sent = Assert.Single(inner.Requests);
        var proof = Assert.Single(sent.Proofs);
        Assert.False(DPoPTestServices.ReadPayload(proof).TryGetProperty("ath", out _));
    }

    [Fact]
    public async Task SendAsync_WhenTheRequestHasADPoPHeader_ReplacesIt()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var answer = Answer(HttpStatusCode.OK);
        inner.Enqueue(answer);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri);
        request.Headers.TryAddWithoutValidation("DPoP", "stale");

        await invoker.SendAsync(request, CancellationToken.None);

        var sent = Assert.Single(inner.Requests);
        var proof = Assert.Single(sent.Proofs);
        Assert.NotEqual("stale", proof);
    }

    [Fact]
    public async Task SendAsync_WhenTheUriIsRelative_Throws()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, "/orders");

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await invoker.SendAsync(request, CancellationToken.None)
        );

        Assert.Empty(inner.Requests);
    }

    [Fact]
    public async Task SendAsync_WhenAnOriginSuppliedANonce_SendsItToThatOriginOnly()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var first = Answer(HttpStatusCode.OK, "n-1");
        using var second = Answer(HttpStatusCode.OK);
        using var third = Answer(HttpStatusCode.OK);
        inner.Enqueue(first);
        inner.Enqueue(second);
        inner.Enqueue(third);
        using var invoker = CreateInvoker(services, store, inner);
        using var firstRequest = CreateRequest(HttpMethod.Get, OrdersUri);
        using var secondRequest = CreateRequest(HttpMethod.Get, "https://api.example/items");
        using var thirdRequest = CreateRequest(HttpMethod.Get, "https://other.example/orders");

        await invoker.SendAsync(firstRequest, CancellationToken.None);
        await invoker.SendAsync(secondRequest, CancellationToken.None);
        await invoker.SendAsync(thirdRequest, CancellationToken.None);

        Assert.Equal(3, inner.Requests.Count);
        var secondProof = Assert.Single(inner.Requests[1].Proofs);
        var thirdProof = Assert.Single(inner.Requests[2].Proofs);
        var secondValidated = DPoPTestServices.ValidateProof(
            services,
            secondProof,
            "GET",
            "https://api.example/items"
        );
        var thirdValidated = DPoPTestServices.ValidateProof(
            services,
            thirdProof,
            "GET",
            "https://other.example/orders"
        );
        Assert.Equal("n-1", secondValidated.Nonce);
        Assert.Null(thirdValidated.Nonce);
    }

    #endregion
}
