// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Jose.Discovery.Telemetry;

/// <summary>
/// Holds the activity source, the fetch duration histogram and the lookup counter of the key set and provider metadata
/// sources, and the names and values of their attributes.
/// </summary>
// See ADR-1635 to ADR-1638.
// OutcomeAttribute, ErrorTypeAttribute, Success, Failure and Other are NCode.Jose's JoseMetrics constants of the same
// names, which JwtMetrics in NCode.Jwt, SdJwtMetrics in NCode.Jwt.SdJwt, CoseMetrics in NCode.Cose and CwtMetrics in
// NCode.Cwt copy too, one vocabulary for every package (ADR-1636 decision 6): a change to one is made to all six. This
// package keeps its own copy for the reason JwtMetrics gives.
internal sealed class DiscoveryMetrics
{
    /// <summary>
    /// The name of the span of each fetch, the fetch duration histogram's name without <c>.duration</c>.
    /// </summary>
    public const string FetchSpanName = "ncode.jose.discovery.fetch";

    /// <summary>
    /// The name of the histogram of the duration of each fetch, in seconds.
    /// </summary>
    public const string FetchDurationName = "ncode.jose.discovery.fetch.duration";

    /// <summary>
    /// The name of the counter of the lookups.
    /// </summary>
    public const string LookupsName = "ncode.jose.discovery.lookups";

    /// <summary>
    /// The name of the attribute that holds the kind of document: <see cref="KeySetDocument"/>,
    /// <see cref="ProviderMetadataDocument"/> or <see cref="StatusListDocument"/>.
    /// </summary>
    public const string DocumentAttribute = "ncode.jose.discovery.document";

    /// <summary>
    /// The name of the attribute that holds how the cache answered a lookup.
    /// </summary>
    public const string CacheResultAttribute = "ncode.jose.discovery.cache_result";

    /// <summary>
    /// The name of the attribute that holds the outcome of a fetch.
    /// </summary>
    public const string OutcomeAttribute = "ncode.jose.outcome";

    /// <summary>
    /// The name of the attribute that holds the failure's code or the full type name of the exception that failed a
    /// fetch.
    /// </summary>
    public const string ErrorTypeAttribute = "error.type";

    /// <summary>
    /// The document of a key set source.
    /// </summary>
    public const string KeySetDocument = "key_set";

    /// <summary>
    /// The document of a provider metadata source.
    /// </summary>
    public const string ProviderMetadataDocument = "provider_metadata";

    /// <summary>
    /// The document of the status list token resolver: a status list token.
    /// </summary>
    // See ADR-1676 decision 8.
    public const string StatusListDocument = "status_list";

    /// <summary>
    /// The cache result of a lookup that a cached document answered within its lifetime.
    /// </summary>
    public const string Hit = "hit";

    /// <summary>
    /// The cache result of a lookup that no cached document could answer and a fetch answered.
    /// </summary>
    public const string Miss = "miss";

    /// <summary>
    /// The cache result of a lookup whose expired document or unknown <c>kid</c> led to a fetch that answered.
    /// </summary>
    public const string Refresh = "refresh";

    /// <summary>
    /// The cache result of a lookup that the last good document answered after a refresh failed.
    /// </summary>
    public const string Stale = "stale";

    /// <summary>
    /// The outcome of a fetch that completed.
    /// </summary>
    public const string Success = "success";

    /// <summary>
    /// The outcome of a fetch that failed, and the cache result of a lookup that no document could answer.
    /// </summary>
    public const string Failure = "failure";

    /// <summary>
    /// The value of an attribute for an exception type that has no name to record.
    /// </summary>
    public const string Other = "_OTHER";

    /// <summary>
    /// Gets the activity source that starts a span for each fetch.
    /// </summary>
    public static ActivitySource ActivitySource { get; } =
        new(DiscoveryTelemetry.ActivitySourceName);

    /// <summary>
    /// Gets the advice that gives the fetch duration histogram its bucket boundaries, in seconds.
    /// </summary>
    private static InstrumentAdvice<double> FetchAdvice { get; } =
        new()
        {
            HistogramBucketBoundaries =
            [
                0.005,
                0.01,
                0.025,
                0.05,
                0.075,
                0.1,
                0.25,
                0.5,
                0.75,
                1,
                2.5,
                5,
                7.5,
                10,
            ],
        };

    /// <summary>
    /// Initializes a new instance of the <see cref="DiscoveryMetrics"/> class. A <see langword="null"/> factory records
    /// no measurement, while the spans still start.
    /// </summary>
    /// <param name="meterFactory">The <see cref="IMeterFactory"/> that creates the meter, or <see langword="null"/>
    /// when the host registers none.</param>
    public DiscoveryMetrics(IMeterFactory? meterFactory)
    {
        var meter = meterFactory?.Create(DiscoveryTelemetry.MeterName);

        FetchDuration = meter?.CreateHistogram(
            FetchDurationName,
            unit: "s",
            "The duration of a fetch of a key set, provider metadata or status list token, its retries included.",
            tags: null,
            FetchAdvice
        );
        Lookups = meter?.CreateCounter<long>(
            LookupsName,
            unit: "{lookup}",
            "The answers of the key set and provider metadata sources and the status list token resolver, by how their cache answered."
        );
    }

    /// <summary>
    /// Gets the fetch duration histogram, or <see langword="null"/> when the host registers no meter factory.
    /// </summary>
    private Histogram<double>? FetchDuration { get; }

    /// <summary>
    /// Gets the lookup counter, or <see langword="null"/> when the host registers no meter factory.
    /// </summary>
    private Counter<long>? Lookups { get; }

    /// <summary>
    /// Gets a value indicating whether the fetch duration histogram is enabled, or any listener is attached to the
    /// activity source.
    /// </summary>
    public bool IsFetchEnabled =>
        FetchDuration is { Enabled: true } || ActivitySource.HasListeners();

    /// <summary>
    /// Starts the span and the clock of one fetch.
    /// </summary>
    /// <param name="document">The kind of document: <see cref="KeySetDocument"/>,
    /// <see cref="ProviderMetadataDocument"/> or <see cref="StatusListDocument"/>.</param>
    /// <returns>The <see cref="DiscoveryFetchMeasurement"/> that records the outcome when the fetch ends.</returns>
    public DiscoveryFetchMeasurement StartFetch(string document)
    {
        var activity = ActivitySource.StartActivity(FetchSpanName, ActivityKind.Internal);
        if (activity is { IsAllDataRequested: true })
            activity.SetTag(DocumentAttribute, document);

        return new DiscoveryFetchMeasurement
        {
            Histogram = FetchDuration,
            Activity = activity,
            Document = document,
            StartTimestamp = Stopwatch.GetTimestamp(),
        };
    }

    /// <summary>
    /// Counts one lookup when the counter is enabled, and does nothing else otherwise.
    /// </summary>
    /// <param name="document">The kind of document: <see cref="KeySetDocument"/>,
    /// <see cref="ProviderMetadataDocument"/> or <see cref="StatusListDocument"/>.</param>
    /// <param name="cacheResult">How the cache answered: <see cref="Hit"/>, <see cref="Miss"/>,
    /// <see cref="Refresh"/>, <see cref="Stale"/> or <see cref="Failure"/>.</param>
    public void RecordLookup(string document, string cacheResult)
    {
        var lookups = Lookups;
        if (lookups is not { Enabled: true })
            return;

        var tags = new TagList
        {
            { DocumentAttribute, document },
            { CacheResultAttribute, cacheResult },
        };
        lookups.Add(1, tags);
    }
}
