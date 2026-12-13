// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Discovery.Transport;
using Polly.Timeout;

namespace NCode.Jose.Discovery.Tests.Transport;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryResilienceHandler"/> class and the pipeline it runs.
/// </summary>
public class DiscoveryResilienceHandlerTests
{
    private static Uri Address { get; } = new("https://issuer.example/jwks");

    private static HttpClient CreateClient(
        DiscoveryOptions options,
        FakeTimeProvider timeProvider,
        StubHttpMessageHandler stub
    )
    {
        var pipeline = DiscoveryPipeline.Create(options, timeProvider);
        var handler = new DiscoveryResilienceHandler(pipeline) { InnerHandler = stub };
        return new HttpClient(handler);
    }

    #region SendAsync Tests

    [Theory]
    [InlineData(HttpStatusCode.RequestTimeout)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task SendAsync_WhenTheStatusIsTransient_RetriesAndReturnsTheNextAnswer(
        HttpStatusCode status
    )
    {
        var options = new DiscoveryOptions { RetryDelay = TimeSpan.Zero };
        using var stub = new StubHttpMessageHandler();
        stub.Enqueue(new HttpResponseMessage(status));
        stub.Enqueue(new HttpResponseMessage(HttpStatusCode.OK));
        using var client = CreateClient(options, new FakeTimeProvider(), stub);

        using var response = await client.GetAsync(Address, CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, stub.Requests.Count);
    }

    [Fact]
    public async Task SendAsync_WhenTheStatusIsNotFound_DoesNotRetry()
    {
        var options = new DiscoveryOptions { RetryDelay = TimeSpan.Zero };
        using var stub = new StubHttpMessageHandler();
        stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotFound));
        using var client = CreateClient(options, new FakeTimeProvider(), stub);

        using var response = await client.GetAsync(Address, CancellationToken.None);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Single(stub.Requests);
    }

    [Fact]
    public async Task SendAsync_WhenEveryAttemptIsUnavailable_StopsAfterTheRetriesAndReturnsTheLastAnswer()
    {
        var options = new DiscoveryOptions { RetryDelay = TimeSpan.Zero };
        using var stub = new StubHttpMessageHandler();
        stub.Enqueue(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        stub.Enqueue(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        stub.Enqueue(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        using var client = CreateClient(options, new FakeTimeProvider(), stub);

        using var response = await client.GetAsync(Address, CancellationToken.None);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(3, stub.Requests.Count);
    }

    [Fact]
    public async Task SendAsync_WhenTheRequestFaults_ThrowsWithoutRetrying()
    {
        var options = new DiscoveryOptions { RetryDelay = TimeSpan.Zero };
        using var stub = new StubHttpMessageHandler();
        stub.Enqueue(
            (_, _) => Task.FromException<HttpResponseMessage>(new HttpRequestException("faulted"))
        );
        using var client = CreateClient(options, new FakeTimeProvider(), stub);

        await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await client.GetAsync(Address, CancellationToken.None)
        );

        Assert.Single(stub.Requests);
    }

    [Fact]
    public async Task SendAsync_WhenAnAttemptOutlastsItsTimeoutAndRetriesRemain_RetriesAndReturnsTheNextAnswer()
    {
        var options = new DiscoveryOptions { RetryDelay = TimeSpan.Zero };
        var timeProvider = new FakeTimeProvider();
        using var stub = new StubHttpMessageHandler();
        stub.Enqueue(
            async (_, token) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
        );
        stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NoContent));
        using var client = CreateClient(options, timeProvider, stub);

        var request = client.GetAsync(Address, CancellationToken.None);
        timeProvider.Advance(options.AttemptTimeout);
        using var response = await request;

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(2, stub.Requests.Count);
    }

    [Fact]
    public async Task SendAsync_WhenTheTotalTimeoutPasses_ThrowsTimeoutRejectedWithoutRetrying()
    {
        var options = new DiscoveryOptions
        {
            AttemptTimeout = TimeSpan.FromSeconds(30),
            TotalTimeout = TimeSpan.FromSeconds(5),
            RetryDelay = TimeSpan.Zero,
        };
        var timeProvider = new FakeTimeProvider();
        using var stub = new StubHttpMessageHandler();
        stub.Enqueue(
            async (_, token) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
        );
        using var client = CreateClient(options, timeProvider, stub);

        var request = client.GetAsync(Address, CancellationToken.None);
        timeProvider.Advance(options.TotalTimeout);

        await Assert.ThrowsAsync<TimeoutRejectedException>(async () => await request);
        Assert.Single(stub.Requests);
    }

    [Fact]
    public async Task SendAsync_WhenAnAttemptOutlastsItsTimeout_ThrowsTimeoutRejected()
    {
        var options = new DiscoveryOptions
        {
            MaxRetryAttempts = 0,
            AttemptTimeout = TimeSpan.FromSeconds(30),
            TotalTimeout = TimeSpan.FromSeconds(60),
        };
        var timeProvider = new FakeTimeProvider();
        using var stub = new StubHttpMessageHandler();
        stub.Enqueue(
            async (_, token) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
        );
        using var client = CreateClient(options, timeProvider, stub);

        var request = client.GetAsync(Address, CancellationToken.None);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        await Assert.ThrowsAsync<TimeoutRejectedException>(async () => await request);
        Assert.Single(stub.Requests);
    }

    #endregion
}
