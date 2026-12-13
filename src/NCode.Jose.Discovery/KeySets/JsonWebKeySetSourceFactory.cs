// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.KeySets;

/// <summary>
/// Creates the key set source of an address known only at run time, such as the <c>jwks_uri</c> a metadata document
/// names.
/// </summary>
/// <param name="fetcher">The fetcher that gets and checks the document.</param>
/// <param name="reader">The reader that turns the document into public keys.</param>
/// <param name="options">The discovery options that hold the cooldown and the stale lifetime.</param>
/// <param name="timeProvider">The clock that decides when a copy expires.</param>
/// <param name="logger">The logger the created sources share.</param>
/// <param name="metrics">The metrics the created sources share.</param>
internal class JsonWebKeySetSourceFactory(
    DocumentFetcher fetcher,
    JsonWebKeySetReader reader,
    IOptions<DiscoveryOptions> options,
    TimeProvider timeProvider,
    ILogger<DefaultJsonWebKeySetSource> logger,
    DiscoveryMetrics metrics
)
{
    /// <summary>
    /// Gets the fetcher that gets and checks the document.
    /// </summary>
    private DocumentFetcher Fetcher { get; } = fetcher;

    /// <summary>
    /// Gets the reader that turns the document into public keys.
    /// </summary>
    private JsonWebKeySetReader Reader { get; } = reader;

    /// <summary>
    /// Gets the discovery options that hold the cooldown and the stale lifetime.
    /// </summary>
    private IOptions<DiscoveryOptions> OptionsAccessor { get; } = options;

    /// <summary>
    /// Gets the clock that decides when a copy expires.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the logger the created sources share.
    /// </summary>
    private ILogger<DefaultJsonWebKeySetSource> Logger { get; } = logger;

    /// <summary>
    /// Gets the metrics the created sources share.
    /// </summary>
    private DiscoveryMetrics Metrics { get; } = metrics;

    /// <summary>
    /// Creates a key set source for the address in the given options.
    /// </summary>
    /// <param name="sourceOptions">
    /// The options of the new source: its address and the private network it may reach.
    /// </param>
    /// <returns>A new key set source that has not fetched its key set yet.</returns>
    public virtual IJsonWebKeySetSource Create(JsonWebKeySetSourceOptions sourceOptions)
    {
        return new DefaultJsonWebKeySetSource(
            sourceOptions,
            Fetcher,
            Reader,
            OptionsAccessor,
            TimeProvider,
            Logger,
            Metrics
        );
    }
}
