// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Caching;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Discovery.StatusLists;

/// <summary>
/// Resolves status list tokens over HTTP. It keeps one <see cref="StatusListTokenSource"/> for each address and media
/// type, so each token is fetched once for its <c>ttl</c>, and drops the sources that no longer hold a usable copy
/// when the options' limit of cached tokens is reached.
/// </summary>
/// <param name="sourceFactory">The factory that creates the source of each address and media type.</param>
/// <param name="options">The options that bound the fetches and the copies.</param>
/// <param name="timeProvider">The clock that decides when a copy expires.</param>
/// <param name="metrics">The metrics that count a lookup the resolver refuses.</param>
// See ADR-1676 decisions 1 and 7.
internal class DefaultStatusListTokenResolver(
    StatusListTokenSourceFactory sourceFactory,
    IOptions<StatusListTokenResolverOptions> options,
    TimeProvider timeProvider,
    DiscoveryMetrics metrics
) : IStatusListTokenResolver
{
    /// <summary>
    /// Gets the factory that creates the source of each address and media type.
    /// </summary>
    private StatusListTokenSourceFactory SourceFactory { get; } = sourceFactory;

    /// <summary>
    /// Gets the options that bound the fetches and the copies.
    /// </summary>
    private IOptions<StatusListTokenResolverOptions> OptionsAccessor { get; } = options;

    /// <summary>
    /// Gets the metrics that count a lookup the resolver refuses.
    /// </summary>
    private DiscoveryMetrics Metrics { get; } = metrics;

    /// <summary>
    /// Gets the source of each address and media type that was asked for and is still kept, within the options'
    /// limit of cached tokens.
    /// </summary>
    private BoundedSourceCache<
        (string Uri, string MediaType),
        StatusListTokenSource
    > Sources { get; } = new(static source => source.StaleUntil, timeProvider);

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
    /// Gets the source of an address and media type, creating it, and then making room for it, when none exists.
    /// </summary>
    /// <param name="uri">The address as the caller wrote it.</param>
    /// <param name="mediaType">The media type to ask for.</param>
    /// <param name="address">The parsed address.</param>
    /// <returns>The source of the address and media type.</returns>
    private StatusListTokenSource GetOrCreateSource(string uri, string mediaType, Uri address)
    {
        var settings = OptionsAccessor.Value;
        return Sources.GetOrAdd((uri, mediaType), settings.MaxCachedTokens, _ =>
            SourceFactory.Create(address, mediaType)
        );
    }
}
