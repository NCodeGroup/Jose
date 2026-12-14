// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Discovery.StatusLists;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Discovery.Tests.StatusLists;

/// <summary>
/// Provides unit tests for the <see cref="StatusListTokenSource"/> class.
/// </summary>
public class StatusListTokenSourceTests : IAsyncLifetime
{
    /// <summary>
    /// The address of the status list token.
    /// </summary>
    private static Uri Address { get; } = new("https://issuer.example/statuslists/1");

    /// <summary>
    /// The instant the fake clock starts at.
    /// </summary>
    private static DateTimeOffset Start { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// A JWT status list token with a ttl of 300 seconds.
    /// </summary>
    private static byte[] LongTtlToken { get; } =
        StatusListTestTokens.Jwt("""{"exp":1900000000,"ttl":300}""");

    /// <summary>
    /// Gets the options of the source under test.
    /// </summary>
    private StatusListTokenResolverOptions ListOptions { get; } = new();

    /// <summary>
    /// Gets the fake clock the tests advance.
    /// </summary>
    private FakeTimeProvider Time { get; } = new(Start);

    /// <summary>
    /// Gets the handler that answers the fetches.
    /// </summary>
    private StubHttpMessageHandler Stub { get; } = new();

    /// <summary>
    /// Gets the service provider that the test owns and disposes.
    /// </summary>
    private ServiceProvider Services { get; }

    /// <summary>
    /// Gets the fetcher over the stub handler.
    /// </summary>
    private DocumentFetcher Fetcher { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListTokenSourceTests"/> class over a stub handler.
    /// </summary>
    public StatusListTokenSourceTests()
    {
        var services = new ServiceCollection();
        services.AddMetrics();
        services
            .AddHttpClient(DiscoveryHttpClientNames.StatusList)
            .ConfigurePrimaryHttpMessageHandler(() => Stub);
        Services = services.BuildServiceProvider();

        var factory = Services.GetRequiredService<IHttpClientFactory>();
        var discoveryOptions = new OptionsWrapper<DiscoveryOptions>(new DiscoveryOptions());
        Fetcher = new DocumentFetcher(factory, discoveryOptions, Time);
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
        Stub.Dispose();
    }

    /// <summary>
    /// Creates the 200 response that answers a fetch with the given token, media type and entity tag.
    /// </summary>
    /// <param name="token">The bytes of the token.</param>
    /// <param name="mediaType">The media type of the answer.</param>
    /// <param name="etag">The entity tag of the answer, or <see langword="null"/> for none.</param>
    /// <returns>The response.</returns>
    private static HttpResponseMessage Token(
        byte[] token,
        string mediaType = StatusListToken.JwtMediaType,
        string? etag = null
    )
    {
        var content = new ByteArrayContent(token);
        content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        if (etag is not null)
        {
            response.Headers.ETag = new EntityTagHeaderValue(etag);
        }

        return response;
    }

    /// <summary>
    /// Creates the 302 response that redirects a fetch to the given location.
    /// </summary>
    /// <param name="location">The absolute address to redirect to.</param>
    /// <returns>The response.</returns>
    private static HttpResponseMessage Redirect(string location)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri(location);
        return response;
    }

    /// <summary>
    /// Creates the source under test over the stub handler.
    /// </summary>
    /// <returns>The source.</returns>
    private StatusListTokenSource CreateSource()
    {
        var meterFactory = Services.GetRequiredService<IMeterFactory>();
        return new StatusListTokenSource(
            Address,
            StatusListToken.JwtMediaType,
            Fetcher,
            new OptionsWrapper<StatusListTokenResolverOptions>(ListOptions),
            Time,
            NullLogger<StatusListTokenSource>.Instance,
            new DiscoveryMetrics(meterFactory)
        );
    }

    /// <summary>
    /// Waits until the stub has received the given number of requests, so a test knows a fetch is in flight.
    /// </summary>
    /// <param name="count">The number of requests to wait for.</param>
    /// <param name="cancellationToken">The token that stops the wait; it also ends after 10 seconds.</param>
    private async ValueTask WaitForRequestsAsync(int count, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        while (Stub.Requests.Count < count)
        {
            await Task.Delay(5, timeout.Token);
        }
    }

    #region GetTokenAsync Tests

    [Fact]
    public async Task GetTokenAsync_WhenTheCopyIsFresh_AnswersTwiceFromOneRequest()
    {
        Stub.Enqueue(Token(LongTtlToken));
        var source = CreateSource();

        var first = await source.GetTokenAsync(CancellationToken.None);
        var second = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(LongTtlToken, first.ToArray());
        Assert.Equal(LongTtlToken, second.ToArray());
        Assert.Single(Stub.Requests);
    }

    [Fact]
    public async Task GetTokenAsync_WhenCallersWaitForTheSameFetch_SendsOneRequest()
    {
        var release = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Stub.Enqueue((_, _) => release.Task);
        var source = CreateSource();

        var first = source.GetTokenAsync(CancellationToken.None).AsTask();
        await WaitForRequestsAsync(1, CancellationToken.None);
        var second = source.GetTokenAsync(CancellationToken.None).AsTask();
        release.SetResult(Token(LongTtlToken));
        var tokens = await Task.WhenAll(first, second);

        Assert.Equal(LongTtlToken, tokens[0].ToArray());
        Assert.Equal(LongTtlToken, tokens[1].ToArray());
        Assert.Single(Stub.Requests);
    }

    [Fact]
    public async Task GetTokenAsync_WhenACallerCancels_ThrowsAndTheSharedFetchStillFillsTheCache()
    {
        var release = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Stub.Enqueue((_, _) => release.Task);
        var source = CreateSource();
        using var cancellation = new CancellationTokenSource();
        var canceled = source.GetTokenAsync(cancellation.Token).AsTask();
        await WaitForRequestsAsync(1, CancellationToken.None);

        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
        release.SetResult(Token(LongTtlToken));
        var token = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(LongTtlToken, token.ToArray());
        Assert.Single(Stub.Requests);
    }

    [Fact]
    public async Task GetTokenAsync_WhenTheTtlEnds_RevalidatesWithTheETagAndKeepsTheBytes()
    {
        Stub.Enqueue(Token(LongTtlToken, etag: "\"v1\""));
        var source = CreateSource();
        await source.GetTokenAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(301));
        Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotModified));

        var token = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(LongTtlToken, token.ToArray());
        Assert.Equal(2, Stub.Requests.Count);
        Assert.Equal("\"v1\"", Stub.Requests[1].Headers.IfNoneMatch.ToString());
    }

    [Fact]
    public async Task GetTokenAsync_WhenARefreshFails_ThrowsAndRemembersTheFailureForTheCooldown()
    {
        Stub.Enqueue(Token(LongTtlToken));
        var source = CreateSource();
        await source.GetTokenAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(301));
        Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotFound));

        var first = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetTokenAsync(CancellationToken.None)
        );
        var second = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetTokenAsync(CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, first.FailureCode);
        Assert.Equal(DiscoveryFailureCodes.FetchFailed, second.FailureCode);
        Assert.Equal(2, Stub.Requests.Count);
    }

    [Fact]
    public async Task GetTokenAsync_WhenAStaleLifetimeIsSet_AnswersTheOldBytesForAFailedRefresh()
    {
        ListOptions.StaleLifetime = TimeSpan.FromMinutes(10);
        Stub.Enqueue(Token(LongTtlToken));
        var source = CreateSource();
        await source.GetTokenAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(301));
        Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotFound));

        var token = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(LongTtlToken, token.ToArray());
        Assert.Equal(2, Stub.Requests.Count);
    }

    [Fact]
    public async Task GetTokenAsync_WhenTheTokenIsPastItsExp_AnswersForTheCooldownThenFetchesAgain()
    {
        var exp = Start.AddSeconds(10).ToUnixTimeSeconds();
        var shortLived = StatusListTestTokens.Jwt($$"""{"exp":{{exp}}}""");
        Stub.Enqueue(Token(shortLived));
        var source = CreateSource();
        await source.GetTokenAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(15));

        var during = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(shortLived, during.ToArray());
        Assert.Single(Stub.Requests);

        Time.Advance(TimeSpan.FromSeconds(20));
        Stub.Enqueue(Token(LongTtlToken));

        var after = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(LongTtlToken, after.ToArray());
        Assert.Equal(2, Stub.Requests.Count);
    }

    [Fact]
    public async Task GetTokenAsync_WhenTheBodyIsEmpty_ThrowsDocumentInvalid()
    {
        Stub.Enqueue(Token([]));
        var source = CreateSource();

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetTokenAsync(CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
    }

    [Fact]
    public async Task GetTokenAsync_WhenTheServerRedirects_FollowsTheLocation()
    {
        Stub.Enqueue(Redirect("https://cdn.example/statuslists/1"));
        Stub.Enqueue(Token(LongTtlToken));
        var source = CreateSource();

        var token = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(LongTtlToken, token.ToArray());
        Assert.Equal(2, Stub.Requests.Count);
        Assert.Equal(new Uri("https://cdn.example/statuslists/1"), Stub.Requests[1].RequestUri);
    }

    [Fact]
    public async Task GetTokenAsync_WhenTheCopyAnswersASecondTime_CountsAMissThenAHit()
    {
        var meterFactory = Services.GetRequiredService<IMeterFactory>();
        using var lookups = new MetricCollector<long>(
            meterFactory,
            DiscoveryTelemetry.MeterName,
            DiscoveryMetrics.LookupsName
        );
        Stub.Enqueue(Token(LongTtlToken));
        var source = CreateSource();

        await source.GetTokenAsync(CancellationToken.None);
        await source.GetTokenAsync(CancellationToken.None);

        var counted = lookups.GetMeasurementSnapshot();
        Assert.Equal(2, counted.Count);
        Assert.Equal("miss", counted[0].Tags["ncode.jose.discovery.cache_result"]);
        Assert.Equal("hit", counted[1].Tags["ncode.jose.discovery.cache_result"]);
        Assert.All(counted, measurement =>
            Assert.Equal("status_list", measurement.Tags["ncode.jose.discovery.document"])
        );
    }

    #endregion

    #region StaleUntil Property Tests

    [Fact]
    public async Task StaleUntil_WhenNothingIsCached_IsNullThenTheEndOfTheTtl()
    {
        Stub.Enqueue(Token(LongTtlToken));
        var source = CreateSource();
        var before = source.StaleUntil;

        await source.GetTokenAsync(CancellationToken.None);

        Assert.Null(before);
        Assert.Equal(Start.AddMinutes(5), source.StaleUntil);
    }

    #endregion
}
