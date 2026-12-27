// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Caching;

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
    /// Gets the source of each issuer and kind that was asked for and is still kept.
    /// </summary>
    private BoundedSourceCache<
        (string Issuer, string Kind),
        DefaultProviderMetadataSource
    > Sources { get; } = new(static source => source.StaleUntil, timeProvider);

    /// <inheritdoc />
    public IProviderMetadataSource GetSource(string issuer, string kind)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(kind);

        // A kept source's issuer and kind passed the checks when it was made, so a later call is one lookup.
        var settings = OptionsAccessor.Value;
        return Sources.GetOrAdd((issuer, kind), settings.MaxSources, CreateSource);
    }

    /// <summary>
    /// Checks an issuer and a kind, then makes their source with the public floor alone (ADR-1727 decision 4).
    /// </summary>
    /// <param name="key">The issuer and the kind the caller named.</param>
    /// <returns>The new source, which has not fetched its metadata yet.</returns>
    private DefaultProviderMetadataSource CreateSource((string Issuer, string Kind) key)
    {
        CheckIssuerAndKind(key.Issuer, key.Kind);

        var sourceOptions = new ProviderMetadataSourceOptions
        {
            Issuer = key.Issuer,
            Kind = key.Kind,
        };
        return ActivatorUtilities.CreateInstance<DefaultProviderMetadataSource>(
            ServiceProvider,
            sourceOptions
        );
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
}
