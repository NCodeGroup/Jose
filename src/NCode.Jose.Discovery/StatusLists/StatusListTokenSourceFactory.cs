// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.StatusLists;

/// <summary>
/// Creates the source of a status list token whose address and media type are known only at run time, from the
/// <c>status</c> claim of the token being checked.
/// </summary>
/// <param name="fetcher">The fetcher that gets and checks the tokens.</param>
/// <param name="options">The options that bound the fetches and the copies.</param>
/// <param name="timeProvider">The clock that decides when a copy expires.</param>
/// <param name="logger">The logger the created sources share.</param>
/// <param name="metrics">The metrics the created sources share.</param>
// See ADR-1676 decision 1.
internal class StatusListTokenSourceFactory(
    DocumentFetcher fetcher,
    IOptions<StatusListTokenResolverOptions> options,
    TimeProvider timeProvider,
    ILogger<StatusListTokenSource> logger,
    DiscoveryMetrics metrics
)
{
    /// <summary>
    /// Gets the fetcher that gets and checks the tokens.
    /// </summary>
    private DocumentFetcher Fetcher { get; } = fetcher;

    /// <summary>
    /// Gets the options that bound the fetches and the copies.
    /// </summary>
    private IOptions<StatusListTokenResolverOptions> OptionsAccessor { get; } = options;

    /// <summary>
    /// Gets the clock that decides when a copy expires.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the logger the created sources share.
    /// </summary>
    private ILogger<StatusListTokenSource> Logger { get; } = logger;

    /// <summary>
    /// Gets the metrics the created sources share.
    /// </summary>
    private DiscoveryMetrics Metrics { get; } = metrics;

    /// <summary>
    /// Creates the source of a status list token.
    /// </summary>
    /// <param name="address">The address of the status list token.</param>
    /// <param name="mediaType">The media type to ask for, which the answer must have.</param>
    /// <returns>A new source that has not fetched its token yet.</returns>
    public virtual StatusListTokenSource Create(Uri address, string mediaType)
    {
        return new StatusListTokenSource(
            address,
            mediaType,
            Fetcher,
            OptionsAccessor,
            TimeProvider,
            Logger,
            Metrics
        );
    }
}
