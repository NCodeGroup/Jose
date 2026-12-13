// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Jose.Discovery.KeySets;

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
    /// Collects the lookups that the host's meter factory counts.
    /// </summary>
    /// <param name="host">The host whose meter factory holds the meter.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<long> CreateLookupCollector(DiscoveryTestHost host) =>
        new(host.Services.GetRequiredService<IMeterFactory>(), MeterName, Lookups);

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

    #endregion
}
