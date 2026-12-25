// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The limits and lifetimes of the resolver that <c>AddStatusListTokenResolver()</c> registers, validated when the host
/// starts. The timeouts and retries of its fetches are those of <see cref="DiscoveryOptions"/>.
/// </summary>
/// <seealso href="/guides/token-status-lists/"/>
// See ADR-1676.
[PublicAPI]
[Experimental("NCJEXP0002")]
public sealed class StatusListTokenResolverOptions
{
    /// <summary>
    /// Gets or sets the largest response body, in bytes, that a fetch reads; a larger response is refused. The default
    /// value is 2 097 152.
    /// </summary>
    public int MaxResponseSizeBytes { get; set; } = 2_097_152;

    /// <summary>
    /// Gets or sets the most redirects a fetch follows, each to an address it vets again; zero follows none. The
    /// default value is 3, and the largest is 10.
    /// </summary>
    public int MaxRedirects { get; set; } = 3;

    /// <summary>
    /// Gets or sets the shortest time a status list token is kept, never past its <c>exp</c>; a shorter lifetime is
    /// raised to it. The default value is 1 minute.
    /// </summary>
    public TimeSpan MinimumLifetime { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Gets or sets the longest time a status list token is kept; a longer lifetime is cut to it. The default value is
    /// 1 hour.
    /// </summary>
    public TimeSpan MaximumLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Gets or sets how long a failed fetch of a status list token is remembered, during which the token is not
    /// fetched again. The default value is 30 seconds.
    /// </summary>
    public TimeSpan RefreshCooldown { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets the time after its lifetime ends that a status list token may still answer when a refresh fails,
    /// never past its <c>exp</c>; zero turns it off. The default value is zero.
    /// </summary>
    public TimeSpan StaleLifetime { get; set; } = TimeSpan.Zero;

    /// <summary>
    /// Gets or sets the most status list tokens the resolver keeps, one per URI and media type. Each holds at most
    /// <see cref="MaxResponseSizeBytes"/> bytes, so the cache holds at most this many times that: 2 GiB at the
    /// defaults. The default value is 1 024.
    /// </summary>
    public int MaxCachedTokens { get; set; } = 1024;
}
