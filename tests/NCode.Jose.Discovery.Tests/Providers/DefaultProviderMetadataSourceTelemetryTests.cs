// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Jose.Discovery.Providers;
using NCode.Jose.Discovery.Tests.Telemetry;

namespace NCode.Jose.Discovery.Tests.Providers;

/// <summary>
/// Provides tests of the lookups and fetches that a <see cref="DefaultProviderMetadataSource"/> records, through the
/// real composition over the stub in place of the network. Each test reads its own container's measurements, and the
/// spans under a parent activity it starts (ADR-1635).
/// </summary>
public class DefaultProviderMetadataSourceTelemetryTests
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
    /// Creates a host whose metadata source is for <see cref="DiscoveryTestHost.Issuer"/>.
    /// </summary>
    /// <returns>The host.</returns>
    private static DiscoveryTestHost CreateHost() =>
        new(configureMetadataSource: options => options.Issuer = DiscoveryTestHost.Issuer);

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
    /// Queues a metadata document of the issuer that names a <c>jwks_uri</c>.
    /// </summary>
    /// <param name="host">The host whose stub answers.</param>
    /// <param name="issuer">The <c>issuer</c> the document names.</param>
    private static void EnqueueMetadata(
        DiscoveryTestHost host,
        string issuer = DiscoveryTestHost.Issuer
    ) =>
        host.Stub.Enqueue(
            StubHttpMessageHandler.Json(
                $$"""{"issuer":"{{issuer}}","jwks_uri":"https://keys.example/jwks"}""",
                "application/json"
            )
        );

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

    #region GetMetadataAsync Tests

    [Fact]
    public async Task GetMetadataAsync_WhenNothingIsCached_CountsAMissOfTheProviderMetadata()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueMetadata(host);

        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);

        var lookup = Assert.Single(lookups.GetMeasurementSnapshot());
        Assert.Equal(1, lookup.Value);
        Assert.Equal("provider_metadata", lookup.Tags["ncode.jose.discovery.document"]);
        Assert.Equal("miss", lookup.Tags["ncode.jose.discovery.cache_result"]);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheCopyIsFresh_CountsAHit()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueMetadata(host);

        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);
        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);

        Assert.Equal("hit", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheCopyHasExpired_CountsARefresh()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueMetadata(host);
        EnqueueMetadata(host);

        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromHours(1));
        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);

        Assert.Equal("refresh", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheRefreshFailsWithinTheStaleLifetime_CountsAStaleAnswer()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueMetadata(host);
        EnqueueNotFound(host);

        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromHours(1));
        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);

        Assert.Equal("stale", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheStaleCopyAnswersWithinTheCooldown_CountsAStaleAnswer()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueMetadata(host);
        EnqueueNotFound(host);

        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromHours(1));
        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);
        host.TimeProvider.Advance(TimeSpan.FromSeconds(10));
        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);

        Assert.Equal(2, host.Stub.Requests.Count);
        Assert.Equal("stale", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheFirstFetchFails_CountsAFailure()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueNotFound(host);

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.MetadataSource.GetMetadataAsync(CancellationToken.None)
        );

        Assert.Equal("failure", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheRememberedFailureAnswersWithinTheCooldown_CountsAFailure()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueNotFound(host);

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.MetadataSource.GetMetadataAsync(CancellationToken.None)
        );
        host.TimeProvider.Advance(TimeSpan.FromSeconds(10));
        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.MetadataSource.GetMetadataAsync(CancellationToken.None)
        );

        Assert.Single(host.Stub.Requests);
        Assert.Equal(2, lookups.GetMeasurementSnapshot().Count);
        Assert.Equal("failure", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheIssuerIsRefused_CountsAFailure()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        var source = ActivatorUtilities.CreateInstance<DefaultProviderMetadataSource>(
            host.Services,
            new ProviderMetadataSourceOptions { Issuer = "http://issuer.example" }
        );

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetMetadataAsync(CancellationToken.None)
        );

        Assert.Equal("failure", GetLastCacheResult(lookups));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheFetchThrowsAnotherException_CountsAFailure()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        host.Stub.Enqueue(
            (_, _) =>
                Task.FromException<HttpResponseMessage>(
                    new InvalidOperationException("The handler failed.")
                )
        );

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await host.MetadataSource.GetMetadataAsync(CancellationToken.None)
        );

        var lookup = Assert.Single(lookups.GetMeasurementSnapshot());
        Assert.Equal("provider_metadata", lookup.Tags["ncode.jose.discovery.document"]);
        Assert.Equal("failure", lookup.Tags["ncode.jose.discovery.cache_result"]);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheCallersTokenIsCanceled_CountsNoLookup()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        host.Stub.Enqueue((_, _) => gate.Task);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await host.MetadataSource.GetMetadataAsync(cancellation.Token)
        );

        Assert.Empty(lookups.GetMeasurementSnapshot());
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheFetchSucceeds_RecordsTheFetchDurationAndSpan()
    {
        await using var host = CreateHost();
        using var fetches = CreateFetchCollector(host);
        EnqueueMetadata(host);
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);

        var tags = Assert.Single(fetches.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, FetchSpan);
        Assert.Equal("provider_metadata", tags["ncode.jose.discovery.document"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("provider_metadata", span.GetTagItem("ncode.jose.discovery.document"));
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheDocumentNamesAnotherIssuer_RecordsIssuerMismatch()
    {
        await using var host = CreateHost();
        using var fetches = CreateFetchCollector(host);
        EnqueueMetadata(host, "https://issuer.example/");
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.MetadataSource.GetMetadataAsync(CancellationToken.None)
        );

        var tags = Assert.Single(fetches.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, FetchSpan);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("issuer_mismatch", tags["error.type"]);
        Assert.Equal("issuer_mismatch", span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheFetchFails_RecordsNoIssuerAddressOrMessageText()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        using var fetches = CreateFetchCollector(host);
        EnqueueNotFound(host);
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await host.MetadataSource.GetMetadataAsync(CancellationToken.None)
        );

        var span = spans.Single(spans.Parent, FetchSpan);
        List<string> recorded = [span.OperationName, span.StatusDescription ?? ""];
        recorded.AddRange(span.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"));
        var lookupTags = Assert.Single(lookups.GetMeasurementSnapshot()).Tags;
        recorded.AddRange(lookupTags.Select(tag => $"{tag.Key}={tag.Value}"));
        var fetchTags = Assert.Single(fetches.GetMeasurementSnapshot()).Tags;
        recorded.AddRange(fetchTags.Select(tag => $"{tag.Key}={tag.Value}"));
        string[] secrets = ["issuer.example", "openid-configuration", exception.Message];
        Assert.DoesNotContain(recorded, text => secrets.Any(secret => text.Contains(secret)));
        Assert.Empty(span.Events);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = CreateHost();
        EnqueueMetadata(host);
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await host.MetadataSource.GetMetadataAsync(CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    #endregion

    #region GetKeysAsync Tests

    [Fact]
    public async Task GetKeysAsync_WhenNothingIsCached_CountsAMissOfEachDocument()
    {
        await using var host = CreateHost();
        using var lookups = CreateLookupCollector(host);
        EnqueueMetadata(host);
        var key = DiscoveryTestKeys.CreateSigningKey(host.Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(host.Services, key);
        host.Stub.Enqueue(StubHttpMessageHandler.Json(keySet));

        await host.MetadataSource.GetKeysAsync("key-1", CancellationToken.None);

        var documents = lookups
            .GetMeasurementSnapshot()
            .Select(lookup =>
                $"{lookup.Tags["ncode.jose.discovery.document"]}={lookup.Tags["ncode.jose.discovery.cache_result"]}"
            );
        Assert.Equal(["provider_metadata=miss", "key_set=miss"], documents);
    }

    #endregion
}
