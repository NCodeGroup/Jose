// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Keys;

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Exports the public part of the benchmarks' keys as JSON Web Keys, the form a key set publishes them in.
/// </summary>
internal static class PublicJsonWebKeys
{
    /// <summary>
    /// Exports the public part of a key as a JSON Web Key.
    /// </summary>
    /// <param name="projections">The catalog that holds the JSON Web Key form of each key type.</param>
    /// <param name="key">The key to export.</param>
    /// <returns>The public JSON Web Key.</returns>
    public static JsonWebKey Export(IJsonWebKeyProjectionCatalog projections, SecretKey key)
    {
        if (!projections.TryGet(key.KeyType, out var projection))
            throw new InvalidOperationException($"No JSON Web Key form for {key.KeyType}.");
        return projection.ExportPublicKey(key)
            ?? throw new InvalidOperationException($"{key.KeyType} has no public JSON Web Key.");
    }

    /// <summary>
    /// Exports the public part of each key as the JSON of a JWK Set.
    /// </summary>
    /// <param name="projections">The catalog that holds the JSON Web Key form of each key type.</param>
    /// <param name="keys">The keys to export.</param>
    /// <returns>The JSON of the JWK Set, which holds a public JSON Web Key for each key.</returns>
    public static string ExportKeySet(
        IJsonWebKeyProjectionCatalog projections,
        IEnumerable<SecretKey> keys
    ) => new JsonWebKeySet([.. keys.Select(key => Export(projections, key))]).ToJsonString();
}
