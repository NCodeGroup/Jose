// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Caching;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.KeySets;

/// <summary>
/// Holds the public keys of one fetched key set with the time they stay fresh and the entity tag of the document.
/// </summary>
/// <param name="Keys">The importable public keys of the set.</param>
/// <param name="ExpiresAt">The time the keys stop being fresh.</param>
/// <param name="ETag">The entity tag of the document, or <see langword="null"/> when the server sent none.</param>
internal sealed record CachedKeySet(
    IReadOnlyCollection<SecretKey> Keys,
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

    /// <summary>
    /// Determines whether one of the keys carries the key identifier.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> to look for.</param>
    /// <returns><see langword="true"/> when a key has this identifier, compared ordinally.</returns>
    public bool Contains(string keyId)
    {
        foreach (var key in Keys)
        {
            if (string.Equals(key.Metadata.KeyId, keyId, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
