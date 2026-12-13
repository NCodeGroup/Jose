// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Jwt.AspNetCore.Endpoints;

// See ADR-1625 decisions 4 to 6 and ADR-1626 decisions 2 and 3.
/// <summary>
/// Answers a request for a JSON Web Key Set with the public halves of the unexpired keys of a key collection provider.
/// </summary>
/// <param name="projectionCatalog">The catalog of the JSON Web Key forms of the key types.</param>
/// <param name="keyCollectionProvider">The provider whose keys the endpoint publishes.</param>
/// <param name="timeProvider">The provider of the time at which a key's expiry is judged.</param>
internal class JsonWebKeySetEndpoint(
    IJsonWebKeyProjectionCatalog projectionCatalog,
    ISecretKeyCollectionProvider keyCollectionProvider,
    TimeProvider timeProvider
)
{
    /// <summary>
    /// Gets the catalog of the JSON Web Key forms of the key types.
    /// </summary>
    private IJsonWebKeyProjectionCatalog ProjectionCatalog { get; } = projectionCatalog;

    /// <summary>
    /// Gets the provider whose keys the endpoint publishes.
    /// </summary>
    private ISecretKeyCollectionProvider KeyCollectionProvider { get; } = keyCollectionProvider;

    /// <summary>
    /// Gets the provider of the time at which a key's expiry is judged.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Creates the set of the public halves of the provider's keys, in the collection's order, leaving out a key that
    /// has expired, a key whose type has no projection and a key that has no public JSON Web Key, such as a symmetric
    /// key.
    /// </summary>
    /// <returns>The JSON Web Key Set to publish.</returns>
    public JsonWebKeySet CreateKeySet()
    {
        var now = TimeProvider.GetUtcNow();
        var keys = new List<JsonWebKey>();
        foreach (var secretKey in KeyCollectionProvider.Collection)
        {
            if (
                secretKey.Metadata.IsExpired(now)
                || !ProjectionCatalog.TryGet(secretKey.KeyType, out var projection)
                || projection.ExportPublicKey(secretKey) is not { } publicKey
            )
            {
                continue;
            }

            keys.Add(publicKey);
        }

        return new JsonWebKeySet(keys);
    }
}
