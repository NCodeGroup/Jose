// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jwk;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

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
        /// <exception cref="ArgumentNullException">
        /// The catalog or <paramref name="secretKey"/> is <c>null</c>.
        /// </exception>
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

        /// <summary>
        /// Imports a JSON Web Key as a public key through the projection its <c>kty</c> names and the secret key type
        /// of that projection, refusing a symmetric key and a key that carries private key material.
        /// </summary>
        /// <param name="keyTypeCatalog">The catalog of the secret key types that import public keys.</param>
        /// <param name="element">The JSON Web Key, a JSON object.</param>
        /// <param name="metadata">
        /// The metadata of the imported key, or <c>null</c> to take its <c>kid</c>, <c>use</c> and <c>alg</c> from the
        /// JSON Web Key's string members.
        /// </param>
        /// <returns>
        /// The imported key and its JSON Web Key, or the code of the first check that failed, one of
        /// <see cref="JsonWebKeyImportFailureCodes"/>.
        /// </returns>
        /// <exception cref="ArgumentNullException">
        /// The catalog or <paramref name="keyTypeCatalog"/> is <c>null</c>.
        /// </exception>
        /// <exception cref="ArgumentException"><paramref name="element"/> is not a JSON object.</exception>
        public JsonWebKeyImportResult ImportPublicKey(
            ISecretKeyTypeCatalog keyTypeCatalog,
            JsonElement element,
            KeyMetadata? metadata = null
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);
            ArgumentNullException.ThrowIfNull(keyTypeCatalog);
            EnsureObject(element);

            if (!TryReadKeyType(element, out var kty))
            {
                return JsonWebKeyImportResult.Fail(
                    JsonWebKeyImportFailureCodes.InvalidKeyType,
                    "The JSON Web Key has no 'kty' string."
                );
            }

            if (
                !catalog.TryGetByJwkKeyType(kty, out var projection)
                || !keyTypeCatalog.TryGet(projection.KeyType, out var descriptor)
            )
            {
                return JsonWebKeyImportResult.Fail(
                    JsonWebKeyImportFailureCodes.UnsupportedKeyType,
                    $"No registered key type imports a JSON Web Key of key type '{kty}'."
                );
            }

            if (!descriptor.IsAsymmetric)
            {
                return JsonWebKeyImportResult.Fail(
                    JsonWebKeyImportFailureCodes.SymmetricKeyType,
                    $"The key type '{kty}' is symmetric and has no public key."
                );
            }

            // The key type's own private members count too, not only the standard private names.
            if (catalog.ContainsPrivateKeyMaterial(element))
            {
                return JsonWebKeyImportResult.Fail(
                    JsonWebKeyImportFailureCodes.PrivateKeyMaterial,
                    "The JSON Web Key carries private key material."
                );
            }

            JsonWebKey jsonWebKey;
            try
            {
                jsonWebKey = new JsonWebKey(element, projection.JwkKeyType);
            }
            catch (ArgumentException exception)
            {
                return JsonWebKeyImportResult.Fail(
                    JsonWebKeyImportFailureCodes.InvalidJsonWebKey,
                    "The JSON Web Key breaks a rule of a JSON Web Key.",
                    exception
                );
            }

            var keyMetadata = metadata
                ?? new KeyMetadata
                {
                    KeyId = jsonWebKey.KeyId,
                    Use = ReadString(element, JsonWebKeyParameterNames.PublicKeyUse),
                    Algorithm = ReadString(element, JsonWebKeyParameterNames.Algorithm),
                };

            try
            {
                var parameters = projection.ReadPublicKey(element);
                var secretKey = ImportPublicKeyMaterial(descriptor, keyMetadata, parameters);
                return JsonWebKeyImportResult.Success(secretKey, jsonWebKey);
            }
            catch (Exception exception)
                when (exception
                        is ArgumentException
                            or FormatException
                            or JsonException
                            or NotSupportedException
                            or CryptographicException
                            or InvalidOperationException
                )
            {
                return JsonWebKeyImportResult.Fail(
                    JsonWebKeyImportFailureCodes.InvalidPublicKey,
                    "The JSON Web Key is not a valid public key of its key type.",
                    exception
                );
            }
        }

        /// <summary>
        /// Tries to import a JSON Web Key as a public key, as <c>ImportPublicKey</c> does, taking the key's
        /// <c>kid</c>, <c>use</c> and <c>alg</c> from its string members.
        /// </summary>
        /// <param name="keyTypeCatalog">The catalog of the secret key types that import public keys.</param>
        /// <param name="element">The JSON Web Key, a JSON object.</param>
        /// <param name="secretKey">When this method returns <c>true</c>, the imported key; otherwise
        /// <c>null</c>.</param>
        /// <returns><c>true</c> when the key was imported; otherwise <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">
        /// The catalog or <paramref name="keyTypeCatalog"/> is <c>null</c>.
        /// </exception>
        /// <exception cref="ArgumentException"><paramref name="element"/> is not a JSON object.</exception>
        public bool TryImportPublicKey(
            ISecretKeyTypeCatalog keyTypeCatalog,
            JsonElement element,
            [NotNullWhen(true)] out SecretKey? secretKey
        )
        {
            var result = catalog.ImportPublicKey(keyTypeCatalog, element);
            secretKey = result.SecretKey;
            return result.IsValid;
        }

        /// <summary>
        /// Tries to read a JSON Web Key Set document under the registered projections' rules. A set whose key carries
        /// private key material is refused whatever the mode; a key of a key type no projection reads is kept,
        /// untyped.
        /// </summary>
        /// <param name="document">The JSON Web Key Set document.</param>
        /// <param name="mode">
        /// Whether a key that isn't a JSON object or breaks a rule of its key type fails the set
        /// (<see cref="JsonWebKeySetReadMode.Strict"/>) or is skipped (<see cref="JsonWebKeySetReadMode.Lenient"/>).
        /// </param>
        /// <param name="keySet">When this method returns <c>true</c>, the set; otherwise <c>null</c>.</param>
        /// <returns>
        /// <c>true</c> when the document is a JSON object with a <c>keys</c> array, no key carries private key
        /// material and, under <see cref="JsonWebKeySetReadMode.Strict"/>, every key is valid.
        /// </returns>
        /// <exception cref="ArgumentNullException">The catalog is <c>null</c>.</exception>
        public bool TryReadJsonWebKeySet(
            JsonElement document,
            JsonWebKeySetReadMode mode,
            [NotNullWhen(true)] out JsonWebKeySet? keySet
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);
            keySet = null;

            if (
                document.ValueKind != JsonValueKind.Object
                || !document.TryGetProperty("keys", out var keys)
                || keys.ValueKind != JsonValueKind.Array
            )
            {
                return false;
            }

            // A set with a private member anywhere is refused as a whole, before any key is kept (RFC 7517 §5).
            foreach (var element in keys.EnumerateArray())
            {
                if (
                    element.ValueKind == JsonValueKind.Object
                    && catalog.ContainsPrivateKeyMaterial(element)
                )
                {
                    return false;
                }
            }

            var length = keys.GetArrayLength();
            var jsonWebKeys = new List<JsonWebKey>(length);
            foreach (var element in keys.EnumerateArray())
            {
                JsonWebKey? jsonWebKey = null;
                if (element.ValueKind == JsonValueKind.Object)
                {
                    try
                    {
                        catalog.TryCreateJsonWebKey(element, out jsonWebKey, out _);
                    }
                    catch (ArgumentException)
                    {
                        jsonWebKey = null;
                    }
                }

                if (jsonWebKey is not null)
                    jsonWebKeys.Add(jsonWebKey);
                else if (mode == JsonWebKeySetReadMode.Strict)
                    return false;
            }

            keySet = new JsonWebKeySet(jsonWebKeys);
            return true;
        }

        /// <summary>
        /// Tries to import the keys of a JSON Web Key Set as public keys, in the set's order, each as
        /// <c>ImportPublicKey</c> imports it, taking its <c>kid</c>, <c>use</c> and <c>alg</c> from its members.
        /// </summary>
        /// <param name="keyTypeCatalog">The catalog of the secret key types that import public keys.</param>
        /// <param name="keySet">The JSON Web Key Set.</param>
        /// <param name="mode">
        /// Whether a key that can't be imported fails the set (<see cref="JsonWebKeySetReadMode.Strict"/>) or is
        /// skipped (<see cref="JsonWebKeySetReadMode.Lenient"/>).
        /// </param>
        /// <param name="secretKeys">When this method returns <c>true</c>, the imported keys; otherwise
        /// <c>null</c>.</param>
        /// <returns>
        /// <c>true</c> unless, under <see cref="JsonWebKeySetReadMode.Strict"/>, a key can't be imported.
        /// </returns>
        /// <exception cref="ArgumentNullException">
        /// The catalog, <paramref name="keyTypeCatalog"/> or <paramref name="keySet"/> is <c>null</c>.
        /// </exception>
        public bool TryImportPublicKeys(
            ISecretKeyTypeCatalog keyTypeCatalog,
            JsonWebKeySet keySet,
            JsonWebKeySetReadMode mode,
            [NotNullWhen(true)] out IReadOnlyCollection<SecretKey>? secretKeys
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);
            ArgumentNullException.ThrowIfNull(keyTypeCatalog);
            ArgumentNullException.ThrowIfNull(keySet);
            secretKeys = null;

            var imported = new List<SecretKey>(keySet.Keys.Length);
            foreach (var jsonWebKey in keySet.Keys)
            {
                var element = jsonWebKey.AsElement();
                var result = catalog.ImportPublicKey(keyTypeCatalog, element);
                if (result.IsValid)
                    imported.Add(result.SecretKey);
                else if (mode == JsonWebKeySetReadMode.Strict)
                    return false;
            }

            secretKeys = imported.AsReadOnly();
            return true;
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
    /// Reads a member that is a string, or <c>null</c> when it is missing or another kind.
    /// </summary>
    /// <param name="element">The JSON object that holds the member.</param>
    /// <param name="name">The name of the member.</param>
    /// <returns>The member's string, or <see langword="null"/> when it is missing or not a string.</returns>
    private static string? ReadString(JsonElement element, string name) =>
        element.TryGetProperty(name, out var member) && member.ValueKind == JsonValueKind.String
            ? member.GetString()
            : null;

    /// <summary>
    /// Imports caller-supplied public key material through a key type descriptor and deserializes it into a
    /// <see cref="SecretKey"/>, as NCode.Secrets' <c>ImportPublicKey</c> does, which the package
    /// <c>NCode.Secrets.Abstractions</c> doesn't hold.
    /// </summary>
    /// <param name="descriptor">The key type descriptor that imports the material.</param>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="parameters">The caller-supplied material to import.</param>
    /// <returns>The deserialized public <see cref="SecretKey"/>.</returns>
    // See ADR-1610 decision 1 and ADR-1715.
    private static SecretKey ImportPublicKeyMaterial(
        ISecretKeyTypeDescriptor descriptor,
        KeyMetadata metadata,
        SecretKeyImportParameters parameters
    )
    {
        using var keyMaterial = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        IBufferWriter<byte> keyMaterialWriter = keyMaterial;
        var imported = descriptor.ImportPublicKeyMaterial(parameters, ref keyMaterialWriter);
        return descriptor.DeserializeKeyMaterial(
            metadata,
            imported.SecretEncoding,
            keyMaterial.WrittenSpan
        );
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
