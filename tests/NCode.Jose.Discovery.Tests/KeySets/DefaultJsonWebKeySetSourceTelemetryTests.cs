// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.Discovery.Tests.Telemetry;

namespace NCode.Jose.Discovery.Tests.KeySets;

/// <summary>
/// Provides tests of the lookups and fetches that a <see cref="DefaultJsonWebKeySetSource"/> records, through the real
/// composition over the stub in place of the network. Each test reads its own container's measurements, and the spans
/// under a parent activity it starts (ADR-1635).
/// </summary>
public class DefaultJsonWebKeySetSourceTelemetryTests
{
    /// <summary>
    /// The name of the meter, as ADR-1636 decision 1 gives it.
    /// </summary>
    private const string MeterName = "NCode.Jose.Discovery";

    /// <summary>
    /// The name of the lookup counter, as ADR-1637 decision 2 gives it.
    /// </summary>
    private const string Lookups = "ncode.jose.discovery.lookups";

    /// <summary>
    /// The name of the fetch duration histogram, as ADR-1637 decision 1 gives it.
    /// </summary>
    private const string FetchDuration = "ncode.jose.discovery.fetch.duration";

    /// <summary>
    /// The name of the fetch span, the histogram's name without <c>.duration</c>.
    /// </summary>
    private const string FetchSpan = "ncode.jose.discovery.fetch";

    /// <summary>
    /// A key identifier whose text no measurement or span may hold.
    /// </summary>
    private const string KeyIdText = "kid-text-3b7a";

    /// <summary>
    /// Collects the lookups that the host's meter factory counts.
    /// </summary>
    /// <param name="host">The host whose meter factory holds the meter.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<long> CreateLookupCollector(DiscoveryTestHost host) =>
        new(host.Services.GetRequiredService<IMeterFactory>(), MeterName, Lookups);

    /// <summary>
    /// Collects the fetch durations that the host's meter factory records.
    /// </summary>
    /// <param name="host">The host whose meter factory holds the meter.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<double> CreateFetchCollector(DiscoveryTestHost host) =>
        new(host.Services.GetRequiredService<IMeterFactory>(), MeterName, FetchDuration);

    /// <summary>
    /// Queues a key set that holds one signing key with the given key identifier.
    /// </summary>
    /// <param name="host">The host whose stub answers.</param>
    /// <param name="keyId">The key identifier of the key.</param>
    private static void EnqueueKeySet(DiscoveryTestHost host, string keyId)
    {
        var key = DiscoveryTestKeys.CreateSigningKey(host.Services, keyId);
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, key);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(keySet));
    }

    /// <summary>
    /// Queues a <c>404</c> answer, a failure the transport never retries.
    /// </summary>
    /// <param name="host">The host whose stub answers.</param>
    private static void EnqueueNotFound(DiscoveryTestHost host) =>
        host.Stub.Enqueue(new HttpResponseMessage(HttpStatusCode.NotFound));

    /// <summary>
    /// Gets the cache result of the last lookup the collector saw.
    /// </summary>
    /// <param name="lookups">The collector of the lookups.</param>
    /// <returns>The value of the cache result attribute.</returns>
    private static object? GetLastCacheResult(MetricCollector<long> lookups)
    {
        var lookup = lookups.LastMeasurement;
        Assert.NotNull(lookup);
        return lookup.Tags["ncode.jose.discovery.cache_result"];
    }

    #region GetKeysAsync Tests

    [Fact]
    public async Task GetKeysAsync_WhenNothingIsCached_CountsAMissOfTheKeySet()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueKeySet(host, "key-1");

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        var lookup = Assert.Single(lookups.GetMeasurementSnapshot());
        Assert.Equal(1, lookup.Value);
        Assert.Equal("key_set", lookup.Tags["ncode.jose.discovery.document"]);
        Assert.Equal("miss", lookup.Tags["ncode.jose.discovery.cache_result"]);
    }

    [Fact]
    public async Task GetKeysAsync_WhenItAnswers_CountsInLookups()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueKeySet(host, "key-1");

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        var counter = Assert.IsType<Counter<long>>(lookups.Instrument);
        Assert.Equal("{lookup}", counter.Unit);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheCopyIsFresh_CountsAHit()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueKeySet(host, "key-1");

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);
        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal("hit", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheCopyHasExpired_CountsARefresh()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueKeySet(host, "key-1");
        EnqueueKeySet(host, "key-1");

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromHours(1));
        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal("refresh", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRefreshFailsWithinTheStaleLifetime_CountsAStaleAnswer()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueKeySet(host, "key-1");
        EnqueueNotFound(host);

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromHours(1));
        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal("stale", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheStaleCopyAnswersWithinTheCooldown_CountsAStaleAnswer()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueKeySet(host, "key-1");
        EnqueueNotFound(host);

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromHours(1));
        await host.Source.GetKeysAsync("key-1", CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromSeconds(10));
        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(2, host.Stub.Requests.Count);
        Assert.Equal("stale", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFirstFetchFails_CountsAFailure()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueNotFound(host);

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.Source.GetKeysAsync("key-1", CancellationToken.None)
        );

        Assert.Equal("failure", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRememberedFailureAnswersWithinTheCooldown_CountsAFailure()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueNotFound(host);

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.Source.GetKeysAsync("key-1", CancellationToken.None)
        );
        host.TimeProvider.Advance(TimeSpan.FromSeconds(10));
        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.Source.GetKeysAsync("key-1", CancellationToken.None)
        );

        Assert.Single(host.Stub.Requests);
        Assert.Equal(2, lookups.GetMeasurementSnapshot().Count);
        Assert.Equal("failure", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheAddressIsRefused_CountsAFailure()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        var factory = host.Services.GetRequiredService<JsonWebKeySetSourceFactory>();
        var source = factory.Create(
            new JsonWebKeySetSourceOptions { Address = "http://keys.example/jwks" }
        );

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetKeysAsync("key-1", CancellationToken.None)
        );

        Assert.Equal("failure", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFetchThrowsAnotherException_CountsAFailure()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        host.Stub.Enqueue(
            (_, _) =>
                Task.FromException<HttpResponseMessage>(
                    new InvalidOperationException("The handler failed.")
                )
        );

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await host.Source.GetKeysAsync("key-1", CancellationToken.None)
        );

        var lookup = Assert.Single(lookups.GetMeasurementSnapshot());
        Assert.Equal("key_set", lookup.Tags["ncode.jose.discovery.document"]);
        Assert.Equal("failure", lookup.Tags["ncode.jose.discovery.cache_result"]);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheCallersTokenIsCanceled_CountsNoLookup()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        host.Stub.Enqueue((_, _) => gate.Task);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await host.Source.GetKeysAsync("key-1", cancellation.Token)
        );

        Assert.Empty(lookups.GetMeasurementSnapshot());
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFetchSucceeds_RecordsTheFetchDurationAndSpan()
    {
        await using var host = new DiscoveryTestHost();
        using var fetches = CreateFetchCollector(host);
        EnqueueKeySet(host, "key-1");
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        var tags = Assert.Single(fetches.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, FetchSpan);
        Assert.Equal("key_set", tags["ncode.jose.discovery.document"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("key_set", span.GetTagItem("ncode.jose.discovery.document"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFetchSucceeds_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new DiscoveryTestHost();
        using var fetches = CreateFetchCollector(host);
        EnqueueKeySet(host, "key-1");

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(fetches.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(14, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheCopyIsFresh_StartsNoSecondFetch()
    {
        await using var host = new DiscoveryTestHost();
        using var fetches = CreateFetchCollector(host);
        EnqueueKeySet(host, "key-1");
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);
        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Single(fetches.GetMeasurementSnapshot());
        spans.Single(spans.Parent, FetchSpan);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFetchFails_RecordsTheFailureCode()
    {
        await using var host = new DiscoveryTestHost();
        using var fetches = CreateFetchCollector(host);
        EnqueueNotFound(host);
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.Source.GetKeysAsync("key-1", CancellationToken.None)
        );

        var tags = Assert.Single(fetches.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, FetchSpan);
        Assert.Equal("fetch_failed", exception.FailureCode);
        Assert.Equal("fetch_failed", tags["error.type"]);
        Assert.Equal("fetch_failed", span.GetTagItem("error.type"));
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFetchThrowsAnotherException_RecordsItsFullTypeName()
    {
        await using var host = new DiscoveryTestHost();
        using var fetches = CreateFetchCollector(host);
        host.Stub.Enqueue(
            (_, _) =>
                Task.FromException<HttpResponseMessage>(
                    new InvalidOperationException("The handler failed.")
                )
        );

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await host.Source.GetKeysAsync("key-1", CancellationToken.None)
        );

        var tags = Assert.Single(fetches.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.InvalidOperationException", tags["error.type"]);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFetchFails_RecordsNoAddressKeyIdOrMessageText()
    {
        await using var host = new DiscoveryTestHost();
        using var lookups = CreateLookupCollector(host);
        using var fetches = CreateFetchCollector(host);
        EnqueueNotFound(host);
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.Source.GetKeysAsync(KeyIdText, CancellationToken.None)
        );

        var span = spans.Single(spans.Parent, FetchSpan);
        List<string> recorded = [span.OperationName, span.StatusDescription ?? ""];
        recorded.AddRange(span.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"));
        var lookupTags = Assert.Single(lookups.GetMeasurementSnapshot()).Tags;
        recorded.AddRange(lookupTags.Select(tag => $"{tag.Key}={tag.Value}"));
        var fetchTags = Assert.Single(fetches.GetMeasurementSnapshot()).Tags;
        recorded.AddRange(fetchTags.Select(tag => $"{tag.Key}={tag.Value}"));
        string[] secrets = ["issuer.example", KeyIdText, exception.Message];
        Assert.DoesNotContain(recorded, text => secrets.Any(secret => text.Contains(secret)));
        Assert.Empty(span.Events);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheDocumentIsRequested_MakesTheFetchSpanCurrent()
    {
        await using var host = new DiscoveryTestHost();
        var key = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, key);
        Activity? requestActivity = null;
        host.Stub.Enqueue(
            (_, _) =>
            {
                requestActivity = Activity.Current;
                return Task.FromResult(StubHttpMessageHandler.Json(keySet));
            }
        );
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        var span = spans.Single(spans.Parent, FetchSpan);
        Assert.Same(span, requestActivity);
    }

    [Fact]
    public async Task GetKeysAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new DiscoveryTestHost();
        EnqueueKeySet(host, "key-1");
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await host.Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    #endregion
}
