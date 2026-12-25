// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose.Json;

namespace NCode.Jwk;

/// <summary>
/// A first-class, immutable <c>JSON Web Key Set</c> (RFC 7517 §5): the <c>keys</c> document published at a
/// <c>jwks_uri</c> and fetched to verify signatures or encrypt payloads.
/// </summary>
/// <remarks>
/// A set deserialized through <c>System.Text.Json</c> types each key with the standard descriptor of its <c>kty</c>
/// only. The constructor and the <see cref="Parse(string, IReadOnlyCollection{JsonWebKeyTypeDescriptor})"/> overload
/// that take descriptors type the keys of contributed key types. A set whose key carries a private member is refused
/// whole, as <see cref="JsonWebKey"/> refuses the key.
/// </remarks>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc7517#section-5">RFC 7517 Section 5 - JWK Set
/// Format</seealso>
/// <seealso href="/guides/keys/"/>
[PublicAPI]
[JsonConverter(typeof(JsonWebKeySetJsonConverter))]
public sealed class JsonWebKeySet
{
    /// <summary>
    /// An empty <see cref="JsonWebKeySet"/>.
    /// </summary>
    public static JsonWebKeySet Empty { get; } = new([]);

    /// <summary>
    /// Gets the keys that make up the set (RFC 7517 §5.1).
    /// </summary>
    public ImmutableArray<JsonWebKey> Keys { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="JsonWebKeySet"/> class with the specified keys.
    /// </summary>
    /// <param name="keys">The keys that make up the set.</param>
    public JsonWebKeySet(IReadOnlyCollection<JsonWebKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        Keys = [.. keys];
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JsonWebKeySet"/> class from the supplied <see cref="JsonElement"/>,
    /// which must be a JSON object carrying a <c>keys</c> array (RFC 7517 §5.1). Array members that are not JSON
    /// objects or that lack a non-empty string <c>kty</c> are skipped so one malformed key cannot poison the whole set.
    /// Each key uses the standard descriptor of its <c>kty</c>, or none when the key type is not standard.
    /// </summary>
    /// <param name="element">The JWK Set document as a JSON object.</param>
    /// <exception cref="ArgumentException">
    /// The element is not a JSON object carrying a <c>keys</c> array, escapes a UTF-16 surrogate that is not half of a
    /// pair, or a key carries a standard private member.
    /// </exception>
    public JsonWebKeySet(JsonElement element)
        : this(ReadKeys(element, [], nameof(element))) { }

    /// <summary>
    /// Initializes a new instance of the <see cref="JsonWebKeySet"/> class from the supplied <see cref="JsonElement"/>,
    /// which must be a JSON object carrying a <c>keys</c> array (RFC 7517 §5.1), typing the keys of contributed key
    /// types. Array members that are not JSON objects or that lack a non-empty string <c>kty</c> are skipped so one
    /// malformed key cannot poison the whole set. A key whose <c>kty</c> equals the name of a supplied descriptor (an
    /// ordinal comparison) uses that descriptor, even for a standard key type; any other key uses the standard
    /// descriptor of its <c>kty</c>, or none when the key type is not standard.
    /// </summary>
    /// <param name="element">The JWK Set document as a JSON object.</param>
    /// <param name="keyTypeDescriptors">The rules for the contributed key types, each with a distinct name.</param>
    /// <exception cref="ArgumentException">
    /// The element is not a JSON object carrying a <c>keys</c> array, escapes a UTF-16 surrogate that is not half of a
    /// pair, a descriptor is <c>null</c>, two descriptors share one name, or a key carries a private member under the
    /// descriptor it is read with.
    /// </exception>
    public JsonWebKeySet(
        JsonElement element,
        IReadOnlyCollection<JsonWebKeyTypeDescriptor> keyTypeDescriptors
    )
        : this(ReadKeys(element, keyTypeDescriptors, nameof(element))) { }

    /// <summary>
    /// Parses a <see cref="JsonWebKeySet"/> from its JSON text representation.
    /// </summary>
    /// <param name="json">The JWK Set JSON text.</param>
    /// <returns>The parsed <see cref="JsonWebKeySet"/>.</returns>
    /// <exception cref="ArgumentException">
    /// The text is not valid JSON, holds or escapes a UTF-16 surrogate that is not half of a pair, the document is not
    /// a JSON object carrying a <c>keys</c> array, or a key carries a standard private member.
    /// </exception>
    public static JsonWebKeySet Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var element = ParseDocument(json);
        var keys = ReadKeys(element, [], nameof(json));
        return new JsonWebKeySet(keys);
    }

    /// <summary>
    /// Parses a <see cref="JsonWebKeySet"/> from its JSON text representation, typing the keys of contributed key
    /// types. A key whose <c>kty</c> equals the name of a supplied descriptor (an ordinal comparison) uses that
    /// descriptor, even for a standard key type; any other key uses the standard descriptor of its <c>kty</c>, or none
    /// when the key type is not standard.
    /// </summary>
    /// <param name="json">The JWK Set JSON text.</param>
    /// <param name="keyTypeDescriptors">The rules for the contributed key types, each with a distinct name.</param>
    /// <returns>The parsed <see cref="JsonWebKeySet"/>.</returns>
    /// <exception cref="ArgumentException">
    /// The text is not valid JSON, holds or escapes a UTF-16 surrogate that is not half of a pair, the document is not
    /// a JSON object carrying a <c>keys</c> array, a descriptor is <c>null</c>, two descriptors share one name, or a
    /// key carries a private member under the descriptor it is read with.
    /// </exception>
    public static JsonWebKeySet Parse(
        string json,
        IReadOnlyCollection<JsonWebKeyTypeDescriptor> keyTypeDescriptors
    )
    {
        ArgumentNullException.ThrowIfNull(json);
        var element = ParseDocument(json);
        var keys = ReadKeys(element, keyTypeDescriptors, nameof(json));
        return new JsonWebKeySet(keys);
    }

    /// <summary>
    /// Parses the JSON text of a JWK Set, refusing text that is not valid JSON or that holds a UTF-16 surrogate that is
    /// not half of a pair as the caller's argument.
    /// </summary>
    /// <param name="json">The JWK Set JSON text.</param>
    /// <returns>The document as a JSON element.</returns>
    /// <exception cref="ArgumentException">The text is not valid JSON or holds a UTF-16 surrogate that is not half of
    /// a pair.</exception>
    // See ADR-1690 decision 8.
    private static JsonElement ParseDocument(string json)
    {
        try
        {
            return JsonElement.Parse(json);
        }
        catch (JsonException exception)
        {
            throw new ArgumentException("The JWK Set is not valid JSON.", nameof(json), exception);
        }
        catch (ArgumentException)
        {
            // The parse refuses text it cannot transcode to UTF-8. The caught exception is left out as the inner
            // exception on purpose: its own inner exception names the character, and a refusal never names a value
            // (ADR-1573 decision 1).
            throw new ArgumentException(
                "The JWK Set holds a UTF-16 surrogate that is not half of a pair.",
                nameof(json)
            );
        }
    }

    private static Dictionary<string, JsonWebKeyTypeDescriptor> IndexByName(
        IEnumerable<JsonWebKeyTypeDescriptor> keyTypeDescriptors
    )
    {
        ArgumentNullException.ThrowIfNull(keyTypeDescriptors);

        var descriptorsByName = new Dictionary<string, JsonWebKeyTypeDescriptor>(
            StringComparer.Ordinal
        );
        foreach (var descriptor in keyTypeDescriptors)
        {
            if (descriptor is null)
            {
                throw new ArgumentException(
                    "A JWK key type descriptor is null.",
                    nameof(keyTypeDescriptors)
                );
            }

            if (!descriptorsByName.TryAdd(descriptor.Name, descriptor))
            {
                throw new ArgumentException(
                    $"The JWK key type '{descriptor.Name}' is described more than once.",
                    nameof(keyTypeDescriptors)
                );
            }
        }

        return descriptorsByName;
    }

    /// <summary>
    /// Reads the keys of a JWK Set document, each typed by the descriptor named for its <c>kty</c>, and refuses the
    /// whole set for a key that carries a private member. A refusal is reported under <paramref name="paramName"/>,
    /// the caller's parameter, or <c>null</c> when the caller passed none.
    /// </summary>
    /// <param name="element">The JWK Set document as a JSON object.</param>
    /// <param name="keyTypeDescriptors">The rules for the contributed key types, each with a distinct name.</param>
    /// <param name="paramName">The name of the caller's parameter that holds the document, or <c>null</c>.</param>
    /// <returns>The keys of the set.</returns>
    /// <exception cref="ArgumentException">
    /// The element is not a JSON object carrying a <c>keys</c> array, escapes a UTF-16 surrogate that is not half of a
    /// pair, a descriptor is <c>null</c>, two descriptors share one name, or a key carries a private member under the
    /// descriptor it is read with.
    /// </exception>
    internal static List<JsonWebKey> ReadKeys(
        JsonElement element,
        IEnumerable<JsonWebKeyTypeDescriptor> keyTypeDescriptors,
        string? paramName
    )
    {
        var descriptorsByName = IndexByName(keyTypeDescriptors);

        // See ADR-1690 decision 8. System.Text.Json checks a string's escapes only when the string is read, so the
        // document is checked whole before any of its members is read.
        if (element.ValueKind == JsonValueKind.Object)
        {
            var utf8Json = JsonMarshal.GetRawUtf8Value(element);
            if (JsonElements.HasUnpairedSurrogateEscape(utf8Json))
            {
                throw new ArgumentException(
                    "The JWK Set escapes a UTF-16 surrogate that is not half of a pair.",
                    paramName
                );
            }
        }

        // RFC 7517 §5.1: the "keys" member is REQUIRED and is an array of JWK objects.
        if (
            element.ValueKind != JsonValueKind.Object
            || !element.TryGetProperty(JsonWebKeySetParameterNames.Keys, out var keys)
            || keys.ValueKind != JsonValueKind.Array
        )
        {
            throw new ArgumentException("The JWK Set is missing its 'keys' array.", paramName);
        }

        var arrayLength = keys.GetArrayLength();
        var list = new List<JsonWebKey>(arrayLength);
        foreach (var item in keys.EnumerateArray())
        {
            // Members with a missing, non-string or empty 'kty' are skipped so one bad key cannot poison the whole set.
            if (
                item.ValueKind != JsonValueKind.Object
                || !item.TryGetPropertyValue<string>(JsonWebKeyParameterNames.KeyType, out var kty)
                || kty.Length == 0
            )
            {
                continue;
            }

            var descriptor = descriptorsByName.GetValueOrDefault(kty);
            var jsonWebKey = new JsonWebKey(item, descriptor, paramName);
            list.Add(jsonWebKey);
        }

        return list;
    }

    /// <summary>
    /// Attempts to find the key with the specified <c>kid</c>.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> to match.</param>
    /// <param name="key">When this method returns <c>true</c>, the matching key; otherwise, <c>null</c>.</param>
    /// <returns><c>true</c> when a matching key was found; otherwise <c>false</c>.</returns>
    public bool TryGetKey(string keyId, [NotNullWhen(true)] out JsonWebKey? key)
    {
        foreach (var candidate in Keys)
        {
            if (string.Equals(candidate.KeyId, keyId, StringComparison.Ordinal))
            {
                key = candidate;
                return true;
            }
        }

        key = null;
        return false;
    }

    /// <summary>
    /// Returns the JSON text representation of this set.
    /// </summary>
    /// <returns>The JWK Set JSON text.</returns>
    public string ToJsonString()
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            WriteTo(writer);
        }

        return SecureEncoding.UTF8.GetString(buffer.WrittenSpan);
    }

    internal void WriteTo(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WritePropertyName(JsonWebKeySetParameterNames.Keys);
        writer.WriteStartArray();
        foreach (var key in Keys)
        {
            key.WriteTo(writer);
        }

        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    /// <summary>
    /// Returns a text form that names the number of keys and each key's text form, such as
    /// <c>JsonWebKeySet { count = 1, keys = [JsonWebKey { kty = EC, kid = k1 }] }</c>, and shows no key's other members.
    /// <see cref="ToJsonString"/> returns the set's JSON text.
    /// </summary>
    /// <returns>The set's text form.</returns>
    public override string ToString() =>
        $"JsonWebKeySet {{ count = {Keys.Length}, keys = [{string.Join(", ", Keys)}] }}";
}
