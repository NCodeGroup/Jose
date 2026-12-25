// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides the metadata of one configured issuer and the public keys of the key set its <c>jwks_uri</c> names, which
/// the source fetches, caches and refreshes, or of the <c>jwks</c> its JWT VC Issuer Metadata holds.
/// </summary>
/// <seealso href="/guides/discover-a-provider/"/>
[PublicAPI]
public interface IProviderMetadataSource
{
    /// <summary>
    /// Gets the configured issuer, which the document's <c>issuer</c> equals character for character.
    /// </summary>
    string Issuer { get; }

    /// <summary>
    /// Gets the metadata of the issuer, fetched again when the cached document may no longer answer.
    /// </summary>
    /// <param name="cancellationToken">The token that cancels the caller's wait, never the fetch that other callers
    /// share.</param>
    /// <returns>The metadata of the issuer.</returns>
    /// <exception cref="DiscoveryException">No cached document may answer and the fetch failed.</exception>
    ValueTask<ProviderMetadata> GetMetadataAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Gets the importable keys of the key set the metadata's <c>jwks_uri</c> names, which may be none, or, for the kind
    /// <see cref="ProviderMetadataKinds.JwtVcIssuer"/>, the <c>jwks</c> its metadata holds. When no cached key carries
    /// <paramref name="keyId"/>, a <c>jwks_uri</c> set is fetched again, at most once per refresh cooldown; a
    /// <c>jwks</c> is the document's and is not fetched again. The metadata is not fetched again for an unknown
    /// <c>kid</c>.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> of the key the caller looks for, or a null reference when it names
    /// none.</param>
    /// <param name="cancellationToken">The token that cancels the caller's wait, never the fetch that other callers
    /// share.</param>
    /// <returns>The importable keys of the set.</returns>
    /// <exception cref="DiscoveryException">The metadata or the set can't be fetched and no cached copy may answer, or
    /// the metadata names neither a <c>jwks_uri</c> nor, for its kind, a <c>jwks</c>.</exception>
    ValueTask<IReadOnlyCollection<SecretKey>> GetKeysAsync(
        string? keyId,
        CancellationToken cancellationToken
    );
}
