// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Discovery.StatusLists;

/// <summary>
/// Resolves status list tokens over HTTP. It keeps one <see cref="StatusListTokenSource"/> for each address and media
/// type, so each token is fetched once for its <c>ttl</c>, and drops the sources that no longer hold a usable copy
/// when the options' limit of cached tokens is reached.
/// </summary>
/// <param name="fetcher">The fetcher that gets and checks the tokens.</param>
/// <param name="options">The options that bound the fetches and the copies.</param>
/// <param name="timeProvider">The clock that decides when a copy expires.</param>
/// <param name="logger">The logger the sources share.</param>
/// <param name="metrics">The metrics the sources share.</param>
// See ADR-1676 decisions 1 and 7.
internal class DefaultStatusListTokenResolver(
    DocumentFetcher fetcher,
    IOptions<StatusListTokenResolverOptions> options,
    TimeProvider timeProvider,
    ILogger<StatusListTokenSource> logger,
    DiscoveryMetrics metrics
) : IStatusListTokenResolver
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
    /// Gets the logger the sources share.
    /// </summary>
    private ILogger<StatusListTokenSource> Logger { get; } = logger;

    /// <summary>
    /// Gets the metrics the sources share.
    /// </summary>
    private DiscoveryMetrics Metrics { get; } = metrics;

    /// <summary>
    /// Gets the lock that guards <see cref="Sources"/>.
    /// </summary>
    private Lock Gate { get; } = new();

    /// <summary>
    /// Gets the source of each address and media type that was asked for and is still kept.
    /// </summary>
    private Dictionary<(string Uri, string MediaType), StatusListTokenSource> Sources { get; } = [];

    /// <inheritdoc />
    public async ValueTask<ReadOnlyMemory<byte>> ResolveAsync(
        string uri,
        string mediaType,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(uri);
        ArgumentNullException.ThrowIfNull(mediaType);

        var isJwt = string.Equals(
            mediaType,
            StatusListToken.JwtMediaType,
            StringComparison.Ordinal
        );
        var isCwt = string.Equals(
            mediaType,
            StatusListToken.CwtMediaType,
            StringComparison.Ordinal
        );
        if (!isJwt && !isCwt)
        {
            throw new ArgumentException(
                "The media type is not a status list token media type.",
                nameof(mediaType)
            );
        }

        if (!DiscoveryAddress.TryParse(uri, out var address))
        {
            Metrics.RecordLookup(DiscoveryMetrics.StatusListDocument, DiscoveryMetrics.Failure);
            throw new DiscoveryException(
                "The address of the status list token is not an absolute https address without user information or a fragment."
            )
            {
                FailureCode = DiscoveryFailureCodes.AddressRefused,
            };
        }

        var source = GetOrCreateSource(uri, mediaType, address);
        var token = await source.GetTokenAsync(cancellationToken).ConfigureAwait(false);
        return token;
    }

    /// <summary>
    /// Gets the source of an address and media type, creating it, and first making room for it, when none exists.
    /// </summary>
    /// <param name="uri">The address as the caller wrote it.</param>
    /// <param name="mediaType">The media type to ask for.</param>
    /// <param name="address">The parsed address.</param>
    /// <returns>The source of the address and media type.</returns>
    private StatusListTokenSource GetOrCreateSource(string uri, string mediaType, Uri address)
    {
        var key = (uri, mediaType);
        lock (Gate)
        {
            if (Sources.TryGetValue(key, out var existing))
            {
                return existing;
            }

            var settings = OptionsAccessor.Value;
            MakeRoom(settings.MaxCachedTokens);

            var created = new StatusListTokenSource(
                address,
                mediaType,
                Fetcher,
                OptionsAccessor,
                TimeProvider,
                Logger,
                Metrics
            );
            Sources[key] = created;
            return created;
        }
    }

    /// <summary>
    /// Removes the sources that hold no usable copy, then the sources that stop being usable soonest, until fewer
    /// than the limit remain. The caller holds <see cref="Gate"/>.
    /// </summary>
    /// <param name="limit">The number of sources that may be kept once a new one is added.</param>
    private void MakeRoom(int limit)
    {
        if (Sources.Count < limit)
        {
            return;
        }

        var now = TimeProvider.GetUtcNow();
        var unusable = new List<(string Uri, string MediaType)>();
        foreach (var entry in Sources)
        {
            var staleUntil = entry.Value.StaleUntil;
            if (staleUntil is null || staleUntil <= now)
            {
                unusable.Add(entry.Key);
            }
        }

        foreach (var key in unusable)
        {
            Sources.Remove(key);
        }

        while (Sources.Count >= limit && Sources.Count > 0)
        {
            var soonest = Sources.MinBy(static entry => entry.Value.StaleUntil);
            Sources.Remove(soonest.Key);
        }
    }
}
