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

    /// <summary>
    /// Determines whether the metadata holds a <c>jwks</c> that lacks a key of the identifier, which a fetch of the
    /// document may find.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> to look for.</param>
    /// <returns><see langword="true"/> when the metadata holds a <c>jwks</c> and none of its keys has this identifier,
    /// compared ordinally; <see langword="false"/> when one has it or the metadata holds no <c>jwks</c>.</returns>
    public bool LacksJwksKey(string keyId)
    {
        if (Metadata.Jwks is not { } jwks)
        {
            return false;
        }

        foreach (var key in jwks)
        {
            if (string.Equals(key.Metadata.KeyId, keyId, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }
}
