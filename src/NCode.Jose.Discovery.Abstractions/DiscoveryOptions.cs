// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Discovery;

/// <summary>
/// The limits and lifetimes of the remote document fetches, validated when the host starts. The limits bound the time,
/// the attempts and the size of each fetch, and the lifetimes bound how long a fetched document is kept.
/// </summary>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
[PublicAPI]
public sealed class DiscoveryOptions
{
    /// <summary>
    /// Gets or sets the longest time one attempt to fetch a document may take. The default value is 10 seconds.
    /// </summary>
    public TimeSpan AttemptTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the longest time a fetch may take in all, retries included. The default value is 30 seconds.
    /// </summary>
    public TimeSpan TotalTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets the largest number of times a failed attempt is retried; zero adds no retry. The default value is
    /// 2.
    /// </summary>
    public int MaxRetryAttempts { get; set; } = 2;

    /// <summary>
    /// Gets or sets the delay before a failed attempt is retried. The default value is 1 second.
    /// </summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Gets or sets the largest response body, in bytes, that a fetch reads; a larger response is refused. The default
    /// value is 1 048 576.
    /// </summary>
    public int MaxResponseSizeBytes { get; set; } = 1_048_576;

    /// <summary>
    /// Gets or sets the time a document is kept when its response states no lifetime. The default value is 1 hour.
    /// </summary>
    public TimeSpan DefaultLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Gets or sets the shortest time a document is kept; a shorter stated lifetime is raised to it. The default value
    /// is 5 minutes.
    /// </summary>
    public TimeSpan MinimumLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the longest time a document is kept; a longer stated lifetime is cut to it. The default value is
    /// 24 hours.
    /// </summary>
    public TimeSpan MaximumLifetime { get; set; } = TimeSpan.FromHours(24);

    /// <summary>
    /// Gets or sets the shortest time between two refreshes of one document that its callers ask for. The default
    /// value is 30 seconds.
    /// </summary>
    public TimeSpan RefreshCooldown { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets the time after its lifetime ends that a document may still answer when a refresh fails; zero turns
    /// it off. The default value is 1 hour.
    /// </summary>
    public TimeSpan StaleLifetime { get; set; } = TimeSpan.FromHours(1);
}
