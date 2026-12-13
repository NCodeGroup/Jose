// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using NCode.Buffers;

namespace NCode.Jose.DPoP.Http.Tests;

/// <summary>
/// Provides unit tests for the <see cref="FakeInnerHandler"/> class.
/// </summary>
public class FakeInnerHandlerTests
{
    #region SendAsync Tests

    [Fact]
    public async Task SendAsync_WhenAnAnswerIsQueued_RecordsTheRequestAndReturnsIt()
    {
        using var inner = new FakeInnerHandler();
        using var answer = new HttpResponseMessage(HttpStatusCode.OK);
        inner.Enqueue(answer);
        using var invoker = new HttpMessageInvoker(inner);
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.example/orders")
        {
            Content = new StringContent("a=1", SecureEncoding.UTF8),
        };
        request.Headers.TryAddWithoutValidation("DPoP", "p-1");
        request.Headers.TryAddWithoutValidation("Authorization", "DPoP at-1");

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(answer, response);
        var sent = Assert.Single(inner.Requests);
        Assert.Equal(["p-1"], sent.Proofs);
        Assert.Equal("DPoP at-1", sent.Authorization);
        Assert.Equal("a=1", sent.Body);
    }

    [Fact]
    public async Task SendAsync_WhenNoAnswerIsQueued_Throws()
    {
        using var inner = new FakeInnerHandler();
        using var invoker = new HttpMessageInvoker(inner);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example/orders");

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await invoker.SendAsync(request, CancellationToken.None)
        );
    }

    #endregion
}
