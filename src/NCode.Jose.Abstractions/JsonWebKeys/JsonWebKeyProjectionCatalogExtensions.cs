// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jwk;
using NCode.Secrets.Keys;

namespace NCode.Jose.JsonWebKeys;

/// <summary>
/// Provides extension members for the <see cref="IJsonWebKeyProjectionCatalog"/> abstraction that screen a JSON Web Key
/// element for private key material, build a <see cref="JsonWebKey"/> from it under the registered projections' rules,
/// and export the public JSON Web Keys of secret keys.
/// </summary>
// See ADR-1584, ADR-1585, ADR-1592, ADR-1699 and ADR-1715.
[PublicAPI]
public static class JsonWebKeyProjectionCatalogExtensions
{
    /// <param name="catalog">The <see cref="IJsonWebKeyProjectionCatalog"/> instance.</param>
    extension(IJsonWebKeyProjectionCatalog catalog)
    {
        /// <summary>
        /// Determines whether a JSON Web Key element carries private or secret key material. The element is screened
        /// under the rules of its registered key type; an element whose <c>kty</c> is missing, not a non-empty string
        /// or not registered counts as private when a member is a standard private member name or any registered key
        /// type's private member. An <c>oth</c> member whose value is an empty JSON array lists no prime, so it is
        /// not private under any rules.
        /// </summary>
        /// <param name="element">The JWK members as a JSON object.</param>
        /// <returns><c>true</c> when a member is private; otherwise <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">The catalog is <c>null</c>.</exception>
        /// <exception cref="ArgumentException">The element is not a JSON object.</exception>
        public bool ContainsPrivateKeyMaterial(JsonElement element)
        {
            ArgumentNullException.ThrowIfNull(catalog);
            EnsureObject(element);

            if (
                TryReadKeyType(element, out var kty)
                && catalog.TryGetByJwkKeyType(kty, out var registered)
            )
            {
                return JsonWebKey.ContainsPrivateKeyMaterial(element, registered.JwkKeyType);
            }

            if (JsonWebKey.ContainsPrivateKeyMaterial(element, keyTypeDescriptor: null))
                return true;

            foreach (var projection in catalog.Projections)
            {
                if (JsonWebKey.ContainsPrivateKeyMaterial(element, projection.JwkKeyType))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Builds a <see cref="JsonWebKey"/> from a JSON Web Key element under the rules of its registered key type.
        /// An element whose <c>kty</c> is registered is built under that key type's rules; an element whose
        /// <c>kty</c> is not registered is built under the standard rules once no member is a standard private member
        /// name or any registered key type's private member.
        /// </summary>
        /// <param name="element">The JWK members as a JSON object.</param>
        /// <param name="key">When this method returns <c>true</c>, the built key; otherwise <c>null</c>.</param>
        /// <param name="projection">
        /// When this method returns <c>true</c>, the projection of the key's registered key type, or <c>null</c> when
        /// its <c>kty</c> is not registered; otherwise <c>null</c>.
        /// </param>
        /// <returns>
        /// <c>true</c> when the element has a non-empty string <c>kty</c> and the key is built; <c>false</c> when its
        /// <c>kty</c> is missing, not a string or empty.
        /// </returns>
        /// <exception cref="ArgumentNullException">The catalog is <c>null</c>.</exception>
        /// <exception cref="ArgumentException">
        /// The element is not a JSON object, or carries a private member: under its registered key type's rules, or,
        /// for a <c>kty</c> that is not registered, a standard private member name or any registered key type's
        /// private member.
        /// </exception>
        public bool TryCreateJsonWebKey(
            JsonElement element,
            [NotNullWhen(true)] out JsonWebKey? key,
            out IJsonWebKeyProjection? projection
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);
            EnsureObject(element);

            if (!TryReadKeyType(element, out var kty))
            {
                key = null;
                projection = null;
                return false;
            }

            if (catalog.TryGetByJwkKeyType(kty, out var registered))
            {
                key = new JsonWebKey(element, registered.JwkKeyType);
                projection = registered;
                return true;
            }

            if (catalog.ContainsPrivateKeyMaterial(element))
            {
                throw new ArgumentException(
                    "The JWK's key type has no registered rules, and it carries a member that a standard or registered key type holds private.",
                    nameof(element)
                );
            }

            key = new JsonWebKey(element);
            projection = null;
            return true;
        }

        /// <summary>
        /// Exports the public JSON Web Key of a secret key through the projection of its key type, carrying the key's
        /// <c>kid</c>, <c>use</c> and <c>alg</c> and no private member.
        /// </summary>
        /// <param name="secretKey">The key whose public half is exported.</param>
        /// <param name="publicKey">
        /// When this method returns <c>true</c>, the public JSON Web Key; otherwise <c>null</c>.
        /// </param>
        /// <returns>
        /// <c>true</c> when the key's type has a registered projection and the key has a public form; <c>false</c>
        /// when its type has no projection or it has no public form, such as a symmetric key.
        /// </returns>
        /// <exception cref="ArgumentNullException">The catalog or <paramref name="secretKey"/> is <c>null</c>.</exception>
        public bool TryExportPublicKey(
            SecretKey secretKey,
            [NotNullWhen(true)] out JsonWebKey? publicKey
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);
            ArgumentNullException.ThrowIfNull(secretKey);

            if (!catalog.TryGet(secretKey.KeyType, out var projection))
            {
                publicKey = null;
                return false;
            }

            publicKey = projection.ExportPublicKey(secretKey);
            return publicKey is not null;
        }

        /// <summary>
        /// Exports a JSON Web Key Set of the public JSON Web Keys of secret keys, in the order of
        /// <paramref name="secretKeys"/>, leaving out each key whose type has no projection, each key with no public
        /// form, such as a symmetric key, and each key <paramref name="predicate"/> refuses.
        /// </summary>
        /// <param name="secretKeys">The keys whose public halves are exported.</param>
        /// <param name="predicate">
        /// The test a key passes to be exported, such as that it has not expired, or <c>null</c> to test none.
        /// </param>
        /// <returns>The JSON Web Key Set of the exported keys.</returns>
        /// <exception cref="ArgumentNullException">
        /// The catalog or <paramref name="secretKeys"/> is <c>null</c>, or <paramref name="secretKeys"/> holds a
        /// <c>null</c> key.
        /// </exception>
        public JsonWebKeySet ExportPublicKeySet(
            IReadOnlyCollection<SecretKey> secretKeys,
            Func<SecretKey, bool>? predicate = null
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);
            ArgumentNullException.ThrowIfNull(secretKeys);

            var publicKeys = new List<JsonWebKey>(secretKeys.Count);
            foreach (var secretKey in secretKeys)
            {
                ArgumentNullException.ThrowIfNull(secretKey, nameof(secretKeys));
                if (predicate is not null && !predicate(secretKey))
                    continue;

                if (catalog.TryExportPublicKey(secretKey, out var publicKey))
                    publicKeys.Add(publicKey);
            }

            return new JsonWebKeySet(publicKeys);
        }
    }

    /// <summary>
    /// Throws when a JSON Web Key element is not a JSON object.
    /// </summary>
    /// <param name="element">The JWK members.</param>
    /// <exception cref="ArgumentException">The element is not a JSON object.</exception>
    private static void EnsureObject(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("The JWK is not a JSON object.", nameof(element));
    }

    /// <summary>
    /// Reads a JSON Web Key element's <c>kty</c> when it is a non-empty string.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <param name="kty">When this method returns <c>true</c>, the element's <c>kty</c>; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when the element's <c>kty</c> is a non-empty string; otherwise <c>false</c>.</returns>
    private static bool TryReadKeyType(JsonElement element, [NotNullWhen(true)] out string? kty)
    {
        if (
            element.TryGetProperty(JsonWebKeyParameterNames.KeyType, out var ktyElement)
            && ktyElement.ValueKind == JsonValueKind.String
            && ktyElement.GetString() is { Length: > 0 } value
        )
        {
            kty = value;
            return true;
        }

        kty = null;
        return false;
    }
}
