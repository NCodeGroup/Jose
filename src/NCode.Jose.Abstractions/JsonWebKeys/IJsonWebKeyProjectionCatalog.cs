// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Provides lookup over the registered <see cref="IJsonWebKeyProjection"/> instances, by secret key type and by JSON
/// Web Key <c>kty</c>.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1592.
[PublicAPI]
public interface IJsonWebKeyProjectionCatalog
{
    /// <summary>
    /// Gets the registered projections.
    /// </summary>
    IReadOnlyCollection<IJsonWebKeyProjection> Projections { get; }

    /// <summary>
    /// Looks up the projection of the secret key type, compared ordinally.
    /// </summary>
    /// <param name="keyType">The key-type identifier.</param>
    /// <param name="projection">When this method returns <c>true</c>, the matching projection.</param>
    /// <returns><c>true</c> when a projection is registered for the key type; otherwise <c>false</c>.</returns>
    bool TryGet(string keyType, [NotNullWhen(true)] out IJsonWebKeyProjection? projection);

    /// <summary>
    /// Looks up the projection whose keys a JSON Web Key of the <c>kty</c> represents, compared ordinally.
    /// </summary>
    /// <param name="jwkKeyType">The JSON Web Key <c>kty</c> value.</param>
    /// <param name="projection">When this method returns <c>true</c>, the matching projection.</param>
    /// <returns><c>true</c> when a projection is registered for the <c>kty</c>; otherwise <c>false</c>.</returns>
    bool TryGetByJwkKeyType(
        string jwkKeyType,
        [NotNullWhen(true)] out IJsonWebKeyProjection? projection
    );
}
