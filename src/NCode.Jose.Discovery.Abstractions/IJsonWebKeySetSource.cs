// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides the public keys of one remote <c>JSON Web Key Set (JWK Set)</c>, which the source fetches, caches and
/// refreshes.
/// </summary>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
[PublicAPI]
public interface IJsonWebKeySetSource
{
    /// <summary>
    /// Gets the importable keys of the set, which may be none. When no cached key carries <paramref name="keyId"/>, the
    /// set is fetched again, at most once per refresh cooldown.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> of the key the caller looks for, or a null reference when it names
    /// none.</param>
    /// <param name="cancellationToken">The token that cancels the caller's wait, never the fetch that other callers
    /// share.</param>
    /// <returns>The importable keys of the set.</returns>
    /// <exception cref="DiscoveryException">No cached set may answer and the fetch failed.</exception>
    ValueTask<IReadOnlyCollection<SecretKey>> GetKeysAsync(
        string? keyId,
        CancellationToken cancellationToken
    );
}
