// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jwk;

namespace NCode.Jose.Secrets.KeyTypes;

/// <summary>
/// Provides extension members for the <see cref="ISecretKeyTypeCatalog"/> abstraction that screen a JSON Web Key
/// element for private key material and build a <see cref="JsonWebKey"/> from it under the registered key types' rules.
/// </summary>
// See ADR-1584 and ADR-1585.
[PublicAPI]
public static class SecretKeyTypeCatalogExtensions
{
    /// <param name="catalog">The <see cref="ISecretKeyTypeCatalog"/> instance.</param>
    extension(ISecretKeyTypeCatalog catalog)
    {
        /// <summary>
        /// Determines whether a JSON Web Key element carries private or secret key material. The element is screened
        /// under the rules of its registered key type; an element whose <c>kty</c> is missing, not a non-empty string
        /// or not registered counts as private when a member is a standard private member name or any registered key
        /// type's private member.
        /// </summary>
        /// <param name="element">The JWK members as a JSON object.</param>
        /// <returns><c>true</c> when a member is private; otherwise <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">The catalog is <c>null</c>.</exception>
        /// <exception cref="ArgumentException">The element is not a JSON object.</exception>
        public bool ContainsPrivateKeyMaterial(JsonElement element)
        {
            ArgumentNullException.ThrowIfNull(catalog);

            if (element.ValueKind != JsonValueKind.Object)
                throw new ArgumentException("The JWK is not a JSON object.", nameof(element));

            if (
                element.TryGetProperty(JsonWebKeyParameterNames.KeyType, out var ktyElement)
                && ktyElement.ValueKind == JsonValueKind.String
                && ktyElement.GetString() is { Length: > 0 } kty
                && catalog.TryGetByJwkKeyType(kty, out var descriptor)
                && descriptor.JwkKeyType is { } jwkKeyType
            )
            {
                return JsonWebKey.ContainsPrivateKeyMaterial(element, jwkKeyType);
            }

            if (JsonWebKey.ContainsPrivateKeyMaterial(element, keyTypeDescriptor: null))
                return true;

            foreach (var member in element.EnumerateObject())
            {
                foreach (var registered in catalog.Descriptors)
                {
                    if (registered.JwkKeyType?.PrivateMembers.Contains(member.Name) ?? false)
                        return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Builds a <see cref="JsonWebKey"/> from a JSON Web Key element under the rules of its registered key type.
        /// An element whose <c>kty</c> is registered is built under that key type's rules; an element whose
        /// <c>kty</c> is not registered, or names a key type with no JSON Web Key form, is built under the standard
        /// rules once no member is a standard private member name or any registered key type's private member.
        /// </summary>
        /// <param name="element">The JWK members as a JSON object.</param>
        /// <param name="key">When this method returns <c>true</c>, the built key; otherwise <c>null</c>.</param>
        /// <param name="descriptor">
        /// When this method returns <c>true</c>, the descriptor of the key's registered key type, or <c>null</c> when
        /// its <c>kty</c> is not registered or names a key type with no JSON Web Key form; otherwise <c>null</c>.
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
            out ISecretKeyTypeDescriptor? descriptor
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);

            if (element.ValueKind != JsonValueKind.Object)
                throw new ArgumentException("The JWK is not a JSON object.", nameof(element));

            if (
                !element.TryGetProperty(JsonWebKeyParameterNames.KeyType, out var ktyElement)
                || ktyElement.ValueKind != JsonValueKind.String
                || ktyElement.GetString() is not { Length: > 0 } kty
            )
            {
                key = null;
                descriptor = null;
                return false;
            }

            if (
                catalog.TryGetByJwkKeyType(kty, out var registered)
                && registered.JwkKeyType is { } jwkKeyType
            )
            {
                key = new JsonWebKey(element, jwkKeyType);
                descriptor = registered;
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
            descriptor = null;
            return true;
        }
    }
}
