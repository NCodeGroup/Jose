// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace NCode.Jose.Discovery.Providers;

/// <summary>
/// Keeps one <see cref="DefaultProviderMetadataSource"/> for each issuer and kind the host's code names at run time,
/// made on first use with the kind's well-known address and the public floor, and drops the sources that no longer
/// hold a usable copy when the options' limit is reached. A kept source is found by one lookup: the issuer and the
/// kind are checked only before a source is made for them.
/// </summary>
/// <param name="serviceProvider">The provider that supplies each source's dependencies.</param>
/// <param name="options">The options that bound the number of sources.</param>
/// <param name="timeProvider">The clock that decides whether a source's copy can still answer.</param>
// See ADR-1727.
internal class DefaultProviderMetadataSourceResolver(
    IServiceProvider serviceProvider,
    IOptions<ProviderMetadataSourceResolverOptions> options,
    TimeProvider timeProvider
) : IProviderMetadataSourceResolver
{
    /// <summary>
    /// The longest issuer, in characters, that the resolver makes a source for, since it keeps a source for each
    /// distinct issuer.
    /// </summary>
    public const int MaxIssuerLength = 2048;

    /// <summary>
    /// Gets the provider that supplies each source's dependencies.
    /// </summary>
    private IServiceProvider ServiceProvider { get; } = serviceProvider;

    /// <summary>
    /// Gets the options that bound the number of sources.
    /// </summary>
    private IOptions<ProviderMetadataSourceResolverOptions> OptionsAccessor { get; } = options;

    /// <summary>
    /// Gets the clock that decides whether a source's copy can still answer.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the lock that guards <see cref="Sources"/>.
    /// </summary>
    private Lock Gate { get; } = new();

    /// <summary>
    /// Gets the source of each issuer and kind that was asked for and is still kept.
    /// </summary>
    private Dictionary<
        (string Issuer, string Kind),
        DefaultProviderMetadataSource
    > Sources { get; } = [];

    /// <inheritdoc />
    public IProviderMetadataSource GetSource(string issuer, string kind)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(kind);

        var key = (issuer, kind);
        lock (Gate)
        {
            // A kept source's issuer and kind passed the checks when it was made, so a later call is one lookup.
            if (Sources.TryGetValue(key, out var existing))
            {
                return existing;
            }

            CheckIssuerAndKind(issuer, kind);

            var settings = OptionsAccessor.Value;
            MakeRoom(settings.MaxSources);

            // A source the resolver makes takes the public floor alone (ADR-1727 decision 4).
            var sourceOptions = new ProviderMetadataSourceOptions { Issuer = issuer, Kind = kind };
            var created = ActivatorUtilities.CreateInstance<DefaultProviderMetadataSource>(
                ServiceProvider,
                sourceOptions
            );
            Sources[key] = created;
            return created;
        }
    }

    /// <summary>
    /// Checks the issuer and the kind of a source the resolver is about to make. No message holds the issuer, which
    /// may carry a secret in its user information or query.
    /// </summary>
    /// <param name="issuer">The issuer the caller named.</param>
    /// <param name="kind">The kind the caller named.</param>
    /// <exception cref="ArgumentException">The kind is not one path segment of ASCII letters, digits, <c>-</c>,
    /// <c>.</c> and <c>_</c>.</exception>
    /// <exception cref="DiscoveryException">The issuer is longer than <see cref="MaxIssuerLength"/> characters, or
    /// is not an absolute <c>https</c> address without user information, a query or a fragment.</exception>
    // See ADR-1727 decision 3.
    private static void CheckIssuerAndKind(string issuer, string kind)
    {
        if (!ProviderMetadataAddress.IsKind(kind))
        {
            throw new ArgumentException(
                "The kind must be one path segment of ASCII letters, digits, '-', '.' and '_'.",
                nameof(kind)
            );
        }

        if (issuer.Length > MaxIssuerLength)
        {
            throw new DiscoveryException($"The issuer is longer than {MaxIssuerLength} characters.")
            {
                FailureCode = DiscoveryFailureCodes.AddressRefused,
            };
        }

        if (!ProviderMetadataAddress.IsIssuer(issuer))
        {
            throw new DiscoveryException(
                "The issuer is not an absolute https address without user information, a query or a fragment."
            )
            {
                FailureCode = DiscoveryFailureCodes.AddressRefused,
            };
        }
    }

    /// <summary>
    /// Removes the sources that hold no usable copy, then the sources whose copy stops being usable soonest, until
    /// fewer than the limit remain. The caller holds <see cref="Gate"/>.
    /// </summary>
    /// <param name="limit">The number of sources that may be kept once a new one is added.</param>
    private void MakeRoom(int limit)
    {
        if (Sources.Count < limit)
        {
            return;
        }

        var now = TimeProvider.GetUtcNow();
        var unusable = new List<(string Issuer, string Kind)>();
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
