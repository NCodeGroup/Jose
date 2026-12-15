// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.KeySets;

/// <summary>
/// Matches the <c>kid</c> of a key with the one a caller asks for, ordinally, so the refresh for a <c>kid</c> a set
/// lacks and the choice of the keys a token names agree on what a match is.
/// </summary>
internal static class KeyIdMatch
{
    /// <summary>
    /// Determines whether a key has the <c>kid</c> a caller asks for.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <param name="keyId">The <c>kid</c> the caller asks for.</param>
    /// <returns><see langword="true"/> when the <c>kid</c> of the key is <paramref name="keyId"/>.</returns>
    public static bool IsMatch(SecretKey key, string keyId)
    {
        return string.Equals(key.Metadata.KeyId, keyId, StringComparison.Ordinal);
    }

    /// <summary>
    /// Determines whether any key of a set has the <c>kid</c> a caller asks for.
    /// </summary>
    /// <param name="keys">The keys of the set.</param>
    /// <param name="keyId">The <c>kid</c> the caller asks for.</param>
    /// <returns><see langword="true"/> when the <c>kid</c> of a key is <paramref name="keyId"/>.</returns>
    public static bool AnyMatch(IReadOnlyCollection<SecretKey> keys, string keyId)
    {
        foreach (var key in keys)
        {
            if (IsMatch(key, keyId))
            {
                return true;
            }
        }

        return false;
    }
}
