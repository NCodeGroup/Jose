// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Provides the default implementation of <see cref="IJsonWebKeyProjectionCatalog"/>, indexing the registered
/// <see cref="IJsonWebKeyProjection"/> instances by secret key type and by JSON Web Key <c>kty</c>. When multiple
/// projections share a key type (for example an application-registered override), the last one registered wins; the
/// <c>kty</c> index is built from the projections that remain.
/// </summary>
// See ADR-1592.
internal sealed class DefaultJsonWebKeyProjectionCatalog : IJsonWebKeyProjectionCatalog
{
    private FrozenDictionary<string, IJsonWebKeyProjection> ProjectionsByKeyType { get; }

    private FrozenDictionary<string, IJsonWebKeyProjection> ProjectionsByJwkKeyType { get; }

    /// <inheritdoc />
    public IReadOnlyCollection<IJsonWebKeyProjection> Projections { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultJsonWebKeyProjectionCatalog"/> class.
    /// </summary>
    /// <param name="projections">The registered JSON Web Key projections.</param>
    public DefaultJsonWebKeyProjectionCatalog(IEnumerable<IJsonWebKeyProjection> projections)
    {
        var map = new Dictionary<string, IJsonWebKeyProjection>(StringComparer.Ordinal);
        foreach (var projection in projections)
        {
            map[projection.KeyType] = projection;
        }

        ProjectionsByKeyType = map.ToFrozenDictionary(StringComparer.Ordinal);
        Projections = ProjectionsByKeyType.Values;

        var jwkMap = new Dictionary<string, IJsonWebKeyProjection>(StringComparer.Ordinal);
        foreach (var projection in Projections)
        {
            var jwkKeyType = projection.JwkKeyType.Name;

            if (!jwkMap.TryAdd(jwkKeyType, projection))
            {
                throw new InvalidOperationException(
                    $"The secret key types '{jwkMap[jwkKeyType].KeyType}' and '{projection.KeyType}' are both "
                        + $"represented by the JSON Web Key type '{jwkKeyType}'."
                );
            }
        }

        ProjectionsByJwkKeyType = jwkMap.ToFrozenDictionary(StringComparer.Ordinal);
    }

    /// <inheritdoc />
    public bool TryGet(string keyType, [NotNullWhen(true)] out IJsonWebKeyProjection? projection) =>
        ProjectionsByKeyType.TryGetValue(keyType, out projection);

    /// <inheritdoc />
    public bool TryGetByJwkKeyType(
        string jwkKeyType,
        [NotNullWhen(true)] out IJsonWebKeyProjection? projection
    ) => ProjectionsByJwkKeyType.TryGetValue(jwkKeyType, out projection);
}
