// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Provides unit tests for the <see cref="StubHttpMessageHandler"/> class.
/// </summary>
public class StubHttpMessageHandlerTests
{
    #region SendAsync Tests

    [Fact]
    public async Task SendAsync_WhenAnAnswerIsQueued_ReturnsItAndRecordsTheRequest()
    {
        using var handler = new StubHttpMessageHandler();
        using var invoker = new HttpMessageInvoker(handler);
        using var answer = StubHttpMessageHandler.Json("""{"keys":[]}""");
        handler.Enqueue(answer);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://issuer.test/jwks");

        var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.Same(answer, response);
        var recorded = Assert.Single(handler.Requests);
        Assert.Same(request, recorded);
        Assert.Equal("application/jwk-set+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task SendAsync_WhenNoAnswerIsQueued_Throws()
    {
        using var handler = new StubHttpMessageHandler();
        using var invoker = new HttpMessageInvoker(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://issuer.test/jwks");

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            invoker.SendAsync(request, CancellationToken.None)
        );

        Assert.Contains("https://issuer.test/jwks", exception.Message, StringComparison.Ordinal);
    }

    #endregion
}
