// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using NCode.Jose.Discovery.Logging;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.JsonWebKeys;
using NCode.Jwk;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Discovery.KeySets;

/// <summary>
/// Reads a fetched JWK Set document into the public keys it holds. A set that carries private key material is refused
/// as a whole, and a key that cannot be imported is skipped with a debug message, so one bad key never hides the rest.
/// </summary>
/// <param name="projectionCatalog">The catalog that recognizes and reads the key members of a JWK.</param>
/// <param name="keyTypeCatalog">The catalog of the key types that can import a public key.</param>
/// <param name="logger">The logger of the reader.</param>
// See ADR-1617.
internal class JsonWebKeySetReader(
    IJsonWebKeyProjectionCatalog projectionCatalog,
    ISecretKeyTypeCatalog keyTypeCatalog,
    ILogger<JsonWebKeySetReader> logger
)
{
    /// <summary>
    /// Gets the catalog that recognizes and reads the key members of a JWK.
    /// </summary>
    private IJsonWebKeyProjectionCatalog ProjectionCatalog { get; } = projectionCatalog;

    /// <summary>
    /// Gets the catalog of the key types that can import a public key.
    /// </summary>
    private ISecretKeyTypeCatalog KeyTypeCatalog { get; } = keyTypeCatalog;

    /// <summary>
    /// Gets the logger of the reader.
    /// </summary>
    private ILogger<JsonWebKeySetReader> Logger { get; } = logger;

    /// <summary>
    /// Reads the importable public keys of a JWK Set document.
    /// </summary>
    /// <param name="document">The parsed JWK Set document.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <returns>The public keys the set holds, in document order, in a collection no caller can change.</returns>
    /// <exception cref="DiscoveryException">
    /// The document has no <c>keys</c> array, or a key carries private key material.
    /// </exception>
    public virtual IReadOnlyCollection<SecretKey> Read(JsonElement document, Uri address)
    {
        if (
            document.ValueKind != JsonValueKind.Object
            || !document.TryGetProperty("keys", out var keys)
            || keys.ValueKind != JsonValueKind.Array
        )
        {
            throw CreateFailure(
                address,
                "has no 'keys' array",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        var position = 0;
        foreach (var element in keys.EnumerateArray())
        {
            if (
                element.ValueKind == JsonValueKind.Object
                && ProjectionCatalog.ContainsPrivateKeyMaterial(element)
            )
            {
                throw CreateFailure(
                    address,
                    $"carries a private key member in the key at position {position}",
                    DiscoveryFailureCodes.PrivateKeyRefused
                );
            }

            position++;
        }

        var length = keys.GetArrayLength();
        var result = ImmutableArray.CreateBuilder<SecretKey>(length);
        foreach (var element in keys.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var key = TryImport(element, address);
            if (key is not null)
            {
                result.Add(key);
            }
        }

        return result.DrainToImmutable();
    }

    /// <summary>
    /// Imports one key as a public key, or returns <c>null</c> after logging when it cannot be imported.
    /// </summary>
    /// <param name="element">The key, a JSON object of the set's <c>keys</c> array.</param>
    /// <param name="address">The address the document was fetched from, for messages.</param>
    /// <returns>The public key, or <see langword="null"/> when the key cannot be imported.</returns>
    private SecretKey? TryImport(JsonElement element, Uri address)
    {
        var keyId = ReadString(element, JsonWebKeyParameterNames.KeyId);
        var keyType = ReadString(element, JsonWebKeyParameterNames.KeyType);

        try
        {
            if (
                !ProjectionCatalog.TryCreateJsonWebKey(element, out _, out var projection)
                || projection is null
                || !KeyTypeCatalog.TryGet(projection.KeyType, out var descriptor)
                || !descriptor.IsAsymmetric
            )
            {
                return null;
            }

            var metadata = new KeyMetadata
            {
                KeyId = keyId,
                Use = ReadString(element, JsonWebKeyParameterNames.PublicKeyUse),
                Algorithm = ReadString(element, JsonWebKeyParameterNames.Algorithm),
            };
            var parameters = projection.ReadPublicKey(element);
            return descriptor.ImportPublicKey(metadata, parameters);
        }
        catch (Exception exception)
            when (exception
                    is ArgumentException
                        or FormatException
                        or JsonException
                        or NotSupportedException
                        or CryptographicException
            )
        {
            var redacted = DiscoveryAddress.Redact(address);
            Logger.KeySkipped(keyId, keyType, redacted, exception);
            return null;
        }
    }

    /// <summary>
    /// Reads a member that is a string, or <c>null</c> when it is missing or another kind.
    /// </summary>
    /// <param name="element">The JSON object that holds the member.</param>
    /// <param name="name">The name of the member.</param>
    /// <returns>The member's string, or <see langword="null"/> when it is missing or not a string.</returns>
    private static string? ReadString(JsonElement element, string name)
    {
        if (
            !element.TryGetProperty(name, out var member)
            || member.ValueKind != JsonValueKind.String
        )
        {
            return null;
        }

        return member.GetString();
    }

    /// <summary>
    /// Creates a failure whose message names the key set's address without its query.
    /// </summary>
    /// <param name="address">The address the document was fetched from.</param>
    /// <param name="reason">The reason the document is refused, which completes the sentence of the message.</param>
    /// <param name="failureCode">The stable code of the failure.</param>
    /// <returns>The failure to throw.</returns>
    private static DiscoveryException CreateFailure(Uri address, string reason, string failureCode)
    {
        var redacted = DiscoveryAddress.Redact(address);
        var message = $"The key set at {redacted} {reason}.";
        return new DiscoveryException(message) { FailureCode = failureCode };
    }
}
