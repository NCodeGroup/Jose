// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jwk;

namespace NCode.Jose.Secrets.KeyTypes;

/// <summary>
/// Provides extension members for the <see cref="ISecretKeyTypeCatalog"/> abstraction that screen a JSON Web Key
/// element for private key material under the registered key types' rules.
/// </summary>
// See ADR-1584.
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
    }
}
