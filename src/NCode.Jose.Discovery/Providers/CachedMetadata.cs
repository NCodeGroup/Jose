// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Caching;

namespace NCode.Jose.Discovery.Providers;

/// <summary>
/// Holds the typed metadata of one fetched document with the time it stays fresh and the entity tag of the document.
/// </summary>
/// <param name="Metadata">The metadata the document yielded.</param>
/// <param name="ExpiresAt">The time the metadata stops being fresh.</param>
/// <param name="ETag">The entity tag of the document, or <see langword="null"/> when the server sent none.</param>
internal sealed record CachedMetadata(
    ProviderMetadata Metadata,
    DateTimeOffset ExpiresAt,
    string? ETag
)
{
    /// <summary>
    /// Computes the time until which the copy may still answer when a refresh fails.
    /// </summary>
    /// <param name="staleLifetime">How long past its expiry the copy may answer.</param>
    /// <returns>The expiry plus the stale lifetime, held at the last instant a time can state.</returns>
    public DateTimeOffset StaleUntil(TimeSpan staleLifetime)
    {
        return ExpiryTime.Add(ExpiresAt, staleLifetime);
    }
}
