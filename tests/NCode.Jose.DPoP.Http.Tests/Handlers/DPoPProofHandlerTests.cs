// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Jose.DPoP.Http.Handlers;
using NCode.Jose.DPoP.Http.Nonces;
using NCode.Jose.DPoP.Http.Protocol;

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
        var handler = new DPoPProofHandler(proofService, store, "orders", (_, _) =>
            ValueTask.FromResult(credentials)
        )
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
    /// Creates a <c>401</c> response that challenges with the DPoP scheme and the error, and supplies a nonce when given.
    /// </summary>
    private static HttpResponseMessage Challenge(string error, string? nonce)
    {
        var response = Answer(HttpStatusCode.Unauthorized, nonce);
        response.Headers.TryAddWithoutValidation("WWW-Authenticate", $"DPoP error=\"{error}\"");
        return response;
    }

    /// <summary>
    /// Creates a <c>400</c> response whose JSON body holds the error, and supplies a nonce when given.
    /// </summary>
    private static HttpResponseMessage ErrorBody(string error, string? nonce)
    {
        var response = Answer(HttpStatusCode.BadRequest, nonce);
        var json = $"{{\"error\":\"{error}\"}}";
        response.Content = new StringContent(json, SecureEncoding.UTF8, "application/json");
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
    public async Task SendAsync_WhenTheUriHasUserInfo_SendsAProofWithoutIt()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var answer = Answer(HttpStatusCode.OK);
        inner.Enqueue(answer);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, "https://user:pass@api.example/orders");

        await invoker.SendAsync(request, CancellationToken.None);

        var sent = Assert.Single(inner.Requests);
        var proof = Assert.Single(sent.Proofs);
        var payload = DPoPTestServices.ReadPayload(proof);
        Assert.Equal(OrdersUri, payload.GetProperty(JoseClaimNames.Payload.Htu).GetString());
        DPoPTestServices.ValidateProof(services, proof, "GET", OrdersUri);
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
    public async Task SendAsync_WhenTheDPoPAuthorizationHasNoToken_SendsNoTokenHash()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var answer = Answer(HttpStatusCode.OK);
        inner.Enqueue(answer);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri, authorization: "DPoP");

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

    [Fact]
    public async Task SendAsync_WhenAChallengeAsksForANewNonce_RetriesOnceWithIt()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var refused = Challenge("use_dpop_nonce", "n-1");
        refused.Content = new StringContent("refused", SecureEncoding.UTF8);
        using var accepted = Answer(HttpStatusCode.OK);
        inner.Enqueue(refused);
        inner.Enqueue(accepted);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri);

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(accepted, response);
        Assert.Equal(2, inner.Requests.Count);
        var firstProof = Assert.Single(inner.Requests[0].Proofs);
        var secondProof = Assert.Single(inner.Requests[1].Proofs);
        var firstValidated = DPoPTestServices.ValidateProof(services, firstProof, "GET", OrdersUri);
        var secondValidated = DPoPTestServices.ValidateProof(
            services,
            secondProof,
            "GET",
            OrdersUri
        );
        Assert.Null(firstValidated.Nonce);
        Assert.Equal("n-1", secondValidated.Nonce);
        Assert.NotEqual(firstValidated.Jti, secondValidated.Jti);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await refused.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task SendAsync_WhenAnErrorBodyAsksForANewNonce_RetriesOnceWithIt()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var refused = ErrorBody("use_dpop_nonce", "n-1");
        using var accepted = Answer(HttpStatusCode.OK);
        inner.Enqueue(refused);
        inner.Enqueue(accepted);
        using var invoker = CreateInvoker(services, store, inner);
        using var content = new FormUrlEncodedContent([new("grant_type", "client_credentials")]);
        using var request = CreateRequest(HttpMethod.Post, "https://as.example/token", content);

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, inner.Requests.Count);
        Assert.Equal("grant_type=client_credentials", inner.Requests[0].Body);
        Assert.Equal("grant_type=client_credentials", inner.Requests[1].Body);
        var secondProof = Assert.Single(inner.Requests[1].Proofs);
        var secondValidated = DPoPTestServices.ValidateProof(
            services,
            secondProof,
            "POST",
            "https://as.example/token"
        );
        Assert.Equal("n-1", secondValidated.Nonce);
    }

    [Fact]
    public async Task SendAsync_WhenTheRetryIsRefusedAgain_ReturnsItUnretried()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var first = Challenge("use_dpop_nonce", "n-1");
        using var second = Challenge("use_dpop_nonce", "n-2");
        inner.Enqueue(first);
        inner.Enqueue(second);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri);

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(second, response);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(2, inner.Requests.Count);
        Assert.Equal("n-2", store.GetNonce(new DPoPNonceKey("orders", "https://api.example:443")));
    }

    [Fact]
    public async Task SendAsync_WhenAnUnsizedErrorBodyIsOverTheLimit_ThrowsAndDisposesTheResponse()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var content = new UnsizedContent(new byte[UseNonceChallenge.MaxErrorBodySize + 1]);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var refused = Answer(HttpStatusCode.BadRequest, "n-1");
        refused.Content = content;
        inner.Enqueue(refused);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri);

        await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await invoker.SendAsync(request, CancellationToken.None)
        );

        Assert.Single(inner.Requests);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await refused.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task SendAsync_WhenTheErrorBodyReadIsCancelled_ThrowsWithTheResponseDisposed()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var source = new CancellationTokenSource();
        using var content = new CancellingContent(source);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var refused = Answer(HttpStatusCode.BadRequest, "n-1");
        refused.Content = content;
        inner.Enqueue(refused);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await invoker.SendAsync(request, source.Token)
        );

        Assert.Single(inner.Requests);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await refused.Content.ReadAsStringAsync(CancellationToken.None)
        );
    }

    [Fact]
    public async Task SendAsync_WhenTheBodyIsStreamed_ReturnsTheRefusalUnretried()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var refused = Challenge("use_dpop_nonce", "n-1");
        inner.Enqueue(refused);
        using var invoker = CreateInvoker(services, store, inner);
        await using var stream = new MemoryStream([1, 2, 3]);
        using var content = new StreamContent(stream);
        using var request = CreateRequest(HttpMethod.Post, OrdersUri, content);

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(refused, response);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(inner.Requests);
        Assert.Equal("n-1", store.GetNonce(new DPoPNonceKey("orders", "https://api.example:443")));
    }

    [Fact]
    public async Task SendAsync_WhenTheNonceIsTheOneSent_ReturnsTheRefusalUnretried()
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        store.SetNonce(new DPoPNonceKey("orders", "https://api.example:443"), "n-1");
        using var inner = new FakeInnerHandler();
        using var refused = Challenge("use_dpop_nonce", "n-1");
        inner.Enqueue(refused);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri);

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(refused, response);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(inner.Requests);
    }

    [Theory]
    [InlineData("invalid_dpop_proof", "n-1")]
    [InlineData("use_dpop_nonce", null)]
    public async Task SendAsync_WhenTheRefusalAsksForNoNewNonce_ReturnsItUnretried(
        string error,
        string? nonce
    )
    {
        await using var services = DPoPTestServices.CreateProvider();
        var store = new DPoPNonceStore();
        using var inner = new FakeInnerHandler();
        using var refused = Challenge(error, nonce);
        inner.Enqueue(refused);
        using var invoker = CreateInvoker(services, store, inner);
        using var request = CreateRequest(HttpMethod.Get, OrdersUri);

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(refused, response);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(inner.Requests);
    }

    #endregion

    /// <summary>
    /// Holds a body whose read cancels a token source and then honours the token it was given, as a read cancelled
    /// midway does.
    /// </summary>
    /// <param name="source">The source to cancel when the body is read.</param>
    private sealed class CancellingContent(CancellationTokenSource source) : HttpContent
    {
        /// <summary>
        /// Gets the source to cancel when the body is read.
        /// </summary>
        private CancellationTokenSource Source { get; } = source;

        /// <inheritdoc />
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        /// <inheritdoc />
        protected override async Task SerializeToStreamAsync(
            Stream stream,
            TransportContext? context,
            CancellationToken cancellationToken
        )
        {
            await Source.CancelAsync();
            cancellationToken.ThrowIfCancellationRequested();
        }

        /// <inheritdoc />
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
