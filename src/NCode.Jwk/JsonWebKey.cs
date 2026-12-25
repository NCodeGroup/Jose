// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Jose.Json;

namespace NCode.Jwk;

/// <summary>
/// A first-class, immutable <c>JSON Web Key</c> (RFC 7517) that holds only public members: every way of building one
/// refuses members that carry a private one. The type holds any key type (<c>RSA</c>, <c>EC</c>, <c>OKP</c>,
/// <c>oct</c>, <c>AKP</c>, …), surfaces the standard members as typed accessors, exposes the key-type-specific members
/// by name, and computes the <c>JWK Thumbprint</c> (RFC 7638) and the <c>JWK Thumbprint URI</c> (RFC 9278) used to
/// derive a <c>kid</c> and to bind a token to its key (the <c>jkt</c> confirmation for DPoP and mutual-TLS).
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc7517">RFC 7517 - JSON Web Key (JWK)</seealso>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc7638">RFC 7638 - JWK Thumbprint</seealso>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc9278">RFC 9278 - JWK Thumbprint URI</seealso>
/// <seealso href="/guides/keys/"/>
[PublicAPI]
[JsonConverter(typeof(JsonWebKeyJsonConverter))]
public sealed class JsonWebKey
{
    /// <summary>
    /// The URN prefix of a <c>JWK Thumbprint URI</c> as defined by RFC 9278 §3.
    /// </summary>
    public const string ThumbprintUriPrefix = "urn:ietf:params:oauth:jwk-thumbprint:";

    // Keyed by HashAlgorithmName.Name; the values are Hash Name Strings of the IANA Named Information Hash Algorithm
    // Registry (RFC 9278 §4). Truncated names are never produced (ADR-1119).
    private static FrozenDictionary<string, string> ThumbprintHashNames { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["SHA256"] = "sha-256",
            ["SHA384"] = "sha-384",
            ["SHA512"] = "sha-512",
            ["SHA3-256"] = "sha3-256",
            ["SHA3-384"] = "sha3-384",
            ["SHA3-512"] = "sha3-512",
        }.ToFrozenDictionary(StringComparer.Ordinal);

    // A copy of HashAlgorithmNameExtensions' refused-name check and message (GetSupportedName, CreateNotSupported):
    // NCode.Jwk cannot depend on NCode.Jose.Abstractions, so a change to one copy changes both, and
    // HashAlgorithmNameExtensionsTests compares them (ADR-1571).
    /// <summary>
    /// Returns the name of <paramref name="hashAlgorithmName"/> when a thumbprint may hash with it. A null or empty
    /// name and <c>MD5</c>, compared ordinally ignoring case, are refused before any other check with an
    /// <see cref="ArgumentException"/> that names the algorithm.
    /// </summary>
    /// <param name="hashAlgorithmName">The hash algorithm to check.</param>
    /// <returns>The hash algorithm's name.</returns>
    /// <exception cref="ArgumentException">The name is null, empty or <c>MD5</c>.</exception>
    private static string GetPermittedHashName(HashAlgorithmName hashAlgorithmName)
    {
        var name = hashAlgorithmName.Name;
        if (
            string.IsNullOrEmpty(name)
            || string.Equals(name, HashAlgorithmName.MD5.Name, StringComparison.OrdinalIgnoreCase)
        )
        {
            throw CreateUnsupportedHash(hashAlgorithmName, innerException: null);
        }

        return name;
    }

    /// <summary>
    /// Creates an <see cref="IncrementalHash"/> for <paramref name="hashAlgorithmName"/>. A hash the platform does not
    /// implement is reported as an <see cref="ArgumentException"/> that names the algorithm, with the framework's
    /// <see cref="CryptographicException"/> or <see cref="PlatformNotSupportedException"/> as its inner exception.
    /// </summary>
    /// <param name="hashAlgorithmName">The hash algorithm to create.</param>
    /// <returns>The incremental hash.</returns>
    /// <exception cref="ArgumentException">The platform does not implement the hash algorithm.</exception>
    private static IncrementalHash CreateHasher(HashAlgorithmName hashAlgorithmName)
    {
        try
        {
            return IncrementalHash.CreateHash(hashAlgorithmName);
        }
        catch (Exception exception)
            when (exception is CryptographicException or PlatformNotSupportedException)
        {
            throw CreateUnsupportedHash(hashAlgorithmName, exception);
        }
    }

    /// <summary>
    /// Creates the <see cref="ArgumentException"/> that refuses a hash algorithm. Its parameter is
    /// <c>hashAlgorithmName</c>, and its message, <c>The &lt;name&gt; hash algorithm is not supported.</c>, names the
    /// algorithm.
    /// </summary>
    /// <param name="hashAlgorithmName">The hash algorithm that is refused.</param>
    /// <param name="innerException">The exception that caused the refusal, or <c>null</c> when there is none.</param>
    /// <returns>The exception to throw.</returns>
    private static ArgumentException CreateUnsupportedHash(
        HashAlgorithmName hashAlgorithmName,
        Exception? innerException
    ) =>
        new(
            $"The {hashAlgorithmName} hash algorithm is not supported.",
            nameof(hashAlgorithmName),
            innerException
        );

    // The member tree, a detached immutable JsonElement (net9+): no backing JsonDocument to dispose, no cloning.
    private JsonElement Element { get; }

    /// <summary>
    /// Initializes a new <see cref="JsonWebKey"/> over the supplied <see cref="JsonElement"/>, which must be a JSON
    /// object carrying a non-empty string <c>kty</c> member and no private member. The <see cref="KeyTypeDescriptor"/>
    /// is the standard one for the key's <c>kty</c>, or <c>null</c> when the key type is not standard.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <exception cref="ArgumentException">
    /// The element is not a JSON object, escapes a UTF-16 surrogate that is not half of a pair, lacks a non-empty
    /// string <c>kty</c>, or carries a standard private member.
    /// </exception>
    public JsonWebKey(JsonElement element)
        : this(element, keyTypeDescriptor: null, nameof(element)) { }

    /// <summary>
    /// Initializes a new <see cref="JsonWebKey"/> over the supplied <see cref="JsonElement"/> using the rules of a
    /// contributed key type.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <param name="keyTypeDescriptor">The rules for the key's <c>kty</c>.</param>
    /// <exception cref="ArgumentException">
    /// The key's <c>kty</c> differs from the name of the descriptor, or the element carries a standard private member
    /// or one of the descriptor's <see cref="JsonWebKeyTypeDescriptor.PrivateMembers"/>.
    /// </exception>
    public JsonWebKey(JsonElement element, JsonWebKeyTypeDescriptor keyTypeDescriptor)
        : this(element, RequireDescriptor(keyTypeDescriptor), nameof(element)) { }

    /// <summary>
    /// Initializes a new <see cref="JsonWebKey"/> over the supplied <see cref="JsonElement"/>. A refusal of the members
    /// is reported under <paramref name="paramName"/>, the caller's parameter, or <c>null</c> when the caller passed
    /// none.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <param name="keyTypeDescriptor">
    /// The rules for the key's <c>kty</c>, or <c>null</c> for the standard descriptor of the key's <c>kty</c>, if any.
    /// </param>
    /// <param name="paramName">The name of the caller's parameter that holds the members, or <c>null</c>.</param>
    /// <exception cref="ArgumentException">
    /// The element is not a JSON object, escapes a UTF-16 surrogate that is not half of a pair, lacks a non-empty
    /// string <c>kty</c>, carries a private member, or its <c>kty</c> differs from the name of
    /// <paramref name="keyTypeDescriptor"/>.
    /// </exception>
    internal JsonWebKey(
        JsonElement element,
        JsonWebKeyTypeDescriptor? keyTypeDescriptor,
        string? paramName
    )
    {
        KeyType = ReadKeyType(element, paramName);
        if (keyTypeDescriptor is null)
        {
            KeyTypeDescriptor = JsonWebKeyTypeDescriptors.TryGetStandard(KeyType, out var standard)
                ? standard
                : null;
        }
        else
        {
            if (!string.Equals(KeyType, keyTypeDescriptor.Name, StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"The JWK key type '{KeyType}' does not match the descriptor's key type '{keyTypeDescriptor.Name}'.",
                    nameof(keyTypeDescriptor)
                );
            }

            KeyTypeDescriptor = keyTypeDescriptor;
        }

        EnsurePublic(element, KeyTypeDescriptor, paramName);
        Element = element;
    }

    /// <summary>
    /// Returns <paramref name="keyTypeDescriptor"/> after checking that it is not <c>null</c>.
    /// </summary>
    /// <param name="keyTypeDescriptor">The rules for the key's <c>kty</c>.</param>
    /// <returns>The descriptor.</returns>
    /// <exception cref="ArgumentNullException">The descriptor is <c>null</c>.</exception>
    private static JsonWebKeyTypeDescriptor RequireDescriptor(
        JsonWebKeyTypeDescriptor keyTypeDescriptor
    )
    {
        ArgumentNullException.ThrowIfNull(keyTypeDescriptor);
        return keyTypeDescriptor;
    }

    /// <summary>
    /// Reads the key's non-empty string <c>kty</c> member, refusing members that escape a UTF-16 surrogate that is not
    /// half of a pair before any of them is read.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <param name="paramName">The name of the caller's parameter that holds the members, or <c>null</c>.</param>
    /// <returns>The key's <c>kty</c>.</returns>
    /// <exception cref="ArgumentException">
    /// The element is not a JSON object, escapes a UTF-16 surrogate that is not half of a pair, or lacks a non-empty
    /// string <c>kty</c>.
    /// </exception>
    // See ADR-1690 decision 8. System.Text.Json checks a string's escapes only when the string is read, so the members
    // are checked whole before a key holds them.
    private static string ReadKeyType(JsonElement element, string? paramName)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("The JWK is not a JSON object.", paramName);

        var utf8Json = JsonMarshal.GetRawUtf8Value(element);
        if (JsonElements.HasUnpairedSurrogateEscape(utf8Json))
        {
            throw new ArgumentException(
                "The JWK escapes a UTF-16 surrogate that is not half of a pair.",
                paramName
            );
        }

        if (
            !element.TryGetPropertyValue<string>(JsonWebKeyParameterNames.KeyType, out var kty)
            || kty.Length == 0
        )
        {
            throw new ArgumentException(
                "The JWK is missing a non-empty string 'kty' member.",
                paramName
            );
        }

        return kty;
    }

    /// <summary>
    /// Determines whether the supplied JWK members carry private or secret key material, such as the RSA or EC
    /// <c>d</c>, the AKP <c>priv</c> seed or the symmetric <c>k</c>, so a caller can refuse them before it builds a
    /// <see cref="JsonWebKey"/>, which never holds such a member. A member counts as private when it is a standard
    /// private member name or one of the <see cref="JsonWebKeyTypeDescriptor.PrivateMembers"/> of the supplied
    /// descriptor, except an <c>oth</c> member whose value is an empty JSON array, which lists no prime.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <param name="keyTypeDescriptor">
    /// The rules for the key's <c>kty</c>, or <c>null</c> to test the standard private member names alone.
    /// </param>
    /// <returns><c>true</c> when a member is private; otherwise, <c>false</c>.</returns>
    /// <exception cref="ArgumentException">The element is not a JSON object.</exception>
    public static bool ContainsPrivateKeyMaterial(
        JsonElement element,
        JsonWebKeyTypeDescriptor? keyTypeDescriptor
    )
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("The JWK is not a JSON object.", nameof(element));

        return FindPrivateMember(element, keyTypeDescriptor) is not null;
    }

    /// <summary>
    /// Throws when <paramref name="element"/> carries a private member, naming the first one found and never its value.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <param name="keyTypeDescriptor">
    /// The rules for the key's <c>kty</c>, or <c>null</c> to test the standard private member names alone.
    /// </param>
    /// <param name="paramName">The name of the caller's parameter that holds the members, or <c>null</c>.</param>
    /// <exception cref="ArgumentException">The element carries a private member.</exception>
    private static void EnsurePublic(
        JsonElement element,
        JsonWebKeyTypeDescriptor? keyTypeDescriptor,
        string? paramName
    )
    {
        if (FindPrivateMember(element, keyTypeDescriptor) is { } name)
        {
            throw new ArgumentException(
                $"The JWK carries the private member '{name}'; a JsonWebKey holds only public members.",
                paramName
            );
        }
    }

    /// <summary>
    /// Finds the first member of <paramref name="element"/>, in document order, whose name is a standard private member
    /// name or one of the <see cref="JsonWebKeyTypeDescriptor.PrivateMembers"/> of <paramref name="keyTypeDescriptor"/>.
    /// An <c>oth</c> member whose value is an empty JSON array lists no prime, so it is not private.
    /// </summary>
    /// <param name="element">The JWK members as a JSON object.</param>
    /// <param name="keyTypeDescriptor">
    /// The rules for the key's <c>kty</c>, or <c>null</c> to test the standard private member names alone.
    /// </param>
    /// <returns>The name of the first private member, or <c>null</c> when every member is public.</returns>
    private static string? FindPrivateMember(
        JsonElement element,
        JsonWebKeyTypeDescriptor? keyTypeDescriptor
    )
    {
        foreach (var member in element.EnumerateObject())
        {
            if (IsEmptyOtherPrimesInfo(member))
                continue;

            if (
                JsonWebKeyTypeDescriptors.StandardPrivateMembers.Contains(member.Name)
                || (keyTypeDescriptor?.PrivateMembers.Contains(member.Name) ?? false)
            )
                return member.Name;
        }

        return null;
    }

    /// <summary>
    /// Determines whether <paramref name="member"/> is an <c>oth</c> member whose value is an empty JSON array, which
    /// lists no prime and so carries no private key material (RFC 7518 §6.3.2.7).
    /// </summary>
    /// <param name="member">A member of the JWK.</param>
    /// <returns><c>true</c> when the member is an empty <c>oth</c> array; otherwise, <c>false</c>.</returns>
    // See ADR-1699.
    private static bool IsEmptyOtherPrimesInfo(JsonProperty member) =>
        member.NameEquals(JsonWebKeyParameterNames.OtherPrimesInfo)
        && member.Value.ValueKind == JsonValueKind.Array
        && member.Value.GetArrayLength() == 0;

    /// <summary>
    /// Initializes a new <see cref="JsonWebKey"/> from the supplied members, which must carry a non-empty string
    /// <c>kty</c> member and no private member.
    /// </summary>
    /// <param name="members">The JWK members as a JSON object.</param>
    /// <exception cref="ArgumentException">
    /// The members lack a non-empty string <c>kty</c> or carry a standard private member.
    /// </exception>
    public JsonWebKey(JsonObject members)
        : this(ToElement(members), keyTypeDescriptor: null, nameof(members)) { }

    /// <summary>
    /// Initializes a new <see cref="JsonWebKey"/> from the supplied members using the rules of a contributed key type.
    /// </summary>
    /// <param name="members">The JWK members as a JSON object.</param>
    /// <param name="keyTypeDescriptor">The rules for the key's <c>kty</c>.</param>
    /// <exception cref="ArgumentException">
    /// The key's <c>kty</c> differs from the name of the descriptor, or the members carry a standard private member or
    /// one of the descriptor's <see cref="JsonWebKeyTypeDescriptor.PrivateMembers"/>.
    /// </exception>
    public JsonWebKey(JsonObject members, JsonWebKeyTypeDescriptor keyTypeDescriptor)
        : this(ToElement(members), RequireDescriptor(keyTypeDescriptor), nameof(members)) { }

    /// <summary>
    /// Parses a <see cref="JsonWebKey"/> from its JSON text representation.
    /// </summary>
    /// <param name="json">The JWK JSON text.</param>
    /// <returns>The parsed <see cref="JsonWebKey"/>.</returns>
    /// <exception cref="ArgumentException">
    /// The text is not valid JSON, holds or escapes a UTF-16 surrogate that is not half of a pair, or the key lacks a
    /// non-empty string <c>kty</c> or carries a standard private member.
    /// </exception>
    public static JsonWebKey Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        JsonElement element;
        try
        {
            element = JsonElement.Parse(json);
        }
        catch (JsonException exception)
        {
            throw new ArgumentException("The JWK is not valid JSON.", nameof(json), exception);
        }
        catch (ArgumentException)
        {
            // The parse refuses text it cannot transcode to UTF-8. The caught exception is left out as the inner
            // exception on purpose: its own inner exception names the character, and a refusal never names a value
            // (ADR-1573 decision 1).
            throw new ArgumentException(
                "The JWK holds a UTF-16 surrogate that is not half of a pair.",
                nameof(json)
            );
        }

        return new JsonWebKey(element, keyTypeDescriptor: null, nameof(json));
    }

    /// <summary>
    /// Writes <paramref name="members"/> to a sensitive buffer and parses them as a detached <see cref="JsonElement"/>,
    /// without the reflection-based serializer; the buffer is zeroed, since the members may still carry a private
    /// member the constructor refuses.
    /// </summary>
    /// <param name="members">The JWK members as a JSON object.</param>
    /// <returns>The members as a JSON element.</returns>
    // See ADR-1647.
    private static JsonElement ToElement(JsonObject members)
    {
        ArgumentNullException.ThrowIfNull(members);
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            members.WriteTo(writer);
        }

        return JsonElement.Parse(buffer.WrittenSpan);
    }

    /// <summary>
    /// Gets the <c>kty</c> member, identifying the cryptographic family of the key (RFC 7517 §4.1).
    /// </summary>
    public string KeyType { get; }

    /// <summary>
    /// Gets the rules for this key's <c>kty</c>, or <c>null</c> when the key type is neither standard nor supplied.
    /// </summary>
    public JsonWebKeyTypeDescriptor? KeyTypeDescriptor { get; }

    /// <summary>
    /// Gets the <c>use</c> member (<c>sig</c> / <c>enc</c>), or <c>null</c> when absent (RFC 7517 §4.2).
    /// </summary>
    public string? PublicKeyUse => GetMember(JsonWebKeyParameterNames.PublicKeyUse);

    /// <summary>
    /// Gets the <c>key_ops</c> member, or <c>null</c> when absent (RFC 7517 §4.3).
    /// </summary>
    public IReadOnlyList<string>? KeyOperations =>
        GetStringArray(JsonWebKeyParameterNames.KeyOperations);

    /// <summary>
    /// Gets the <c>alg</c> member, or <c>null</c> when absent (RFC 7517 §4.4).
    /// </summary>
    public string? Algorithm => GetMember(JsonWebKeyParameterNames.Algorithm);

    /// <summary>
    /// Gets the <c>kid</c> member, or <c>null</c> when absent (RFC 7517 §4.5).
    /// </summary>
    public string? KeyId => GetMember(JsonWebKeyParameterNames.KeyId);

    /// <summary>
    /// Gets the <c>x5u</c> member, or <c>null</c> when absent (RFC 7517 §4.6).
    /// </summary>
    public string? X509Url => GetMember(JsonWebKeyParameterNames.X509Url);

    /// <summary>
    /// Gets the <c>x5c</c> X.509 certificate chain, or <c>null</c> when absent (RFC 7517 §4.7).
    /// </summary>
    public IReadOnlyList<string>? X509CertificateChain =>
        GetStringArray(JsonWebKeyParameterNames.X509CertificateChain);

    /// <summary>
    /// Gets the <c>x5t</c> SHA-1 certificate thumbprint, or <c>null</c> when absent (RFC 7517 §4.8).
    /// </summary>
    public string? X509CertificateSha1Thumbprint =>
        GetMember(JsonWebKeyParameterNames.X509CertificateSha1Thumbprint);

    /// <summary>
    /// Gets the <c>x5t#S256</c> SHA-256 certificate thumbprint, or <c>null</c> when absent (RFC 7517 §4.9).
    /// </summary>
    public string? X509CertificateSha256Thumbprint =>
        GetMember(JsonWebKeyParameterNames.X509CertificateSha256Thumbprint);

    /// <summary>
    /// Gets the string value of a member, or <c>null</c> when it is absent or not a string.
    /// </summary>
    /// <param name="name">The member name (see <see cref="JsonWebKeyParameterNames"/>).</param>
    /// <returns>The member's string value, or <c>null</c>.</returns>
    public string? GetMember(string name) =>
        Element.TryGetPropertyValue<string>(name, out var value) ? value : null;

    /// <summary>
    /// Attempts to read a string-valued member of this key.
    /// </summary>
    /// <param name="name">The member name (see <see cref="JsonWebKeyParameterNames"/>).</param>
    /// <param name="value">When this method returns <c>true</c>, the member's string value; otherwise,
    /// <c>null</c>.</param>
    /// <returns><c>true</c> when the member is present and string-valued; otherwise <c>false</c>.</returns>
    public bool TryGetMember(string name, [NotNullWhen(true)] out string? value)
    {
        value = GetMember(name);
        return value is not null;
    }

    /// <summary>
    /// Returns a copy of this key with every member of this key and its <c>kid</c> member set to the supplied value,
    /// added when this key has none and replaced otherwise. The copy keeps the <see cref="KeyTypeDescriptor"/> of this
    /// key, and this key is left unchanged.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> of the copy.</param>
    /// <returns>A <see cref="JsonWebKey"/> that carries the supplied <c>kid</c>.</returns>
    /// <exception cref="ArgumentException">The <paramref name="keyId"/> is <c>null</c> or empty.</exception>
    public JsonWebKey WithKeyId(string keyId)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);

        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            foreach (var member in Element.EnumerateObject())
            {
                if (
                    !string.Equals(
                        member.Name,
                        JsonWebKeyParameterNames.KeyId,
                        StringComparison.Ordinal
                    )
                )
                    member.WriteTo(writer);
            }

            writer.WriteString(JsonWebKeyParameterNames.KeyId, keyId);
            writer.WriteEndObject();
        }

        var parsed = JsonElement.Parse(buffer.WrittenSpan);
        return KeyTypeDescriptor is null
            ? new JsonWebKey(parsed)
            : new JsonWebKey(parsed, KeyTypeDescriptor);
    }

    /// <summary>
    /// Computes the base64url-encoded <c>JWK Thumbprint</c> (RFC 7638) of this key using SHA-256.
    /// </summary>
    /// <returns>The base64url-encoded thumbprint.</returns>
    public string ComputeThumbprint() => ComputeThumbprint(HashAlgorithmName.SHA256);

    /// <summary>
    /// Computes the base64url-encoded <c>JWK Thumbprint</c> (RFC 7638) of this key using the given hash. The members
    /// hashed are the <see cref="JsonWebKeyTypeDescriptor.ThumbprintMembers"/> of the <see cref="KeyTypeDescriptor"/>.
    /// </summary>
    /// <param name="hashAlgorithmName">The hash algorithm to use.</param>
    /// <returns>The base64url-encoded thumbprint.</returns>
    /// <exception cref="ArgumentException">The hash algorithm has no name, is <c>MD5</c>, whose collision
    /// resistance is broken (RFC 6151), or is not one the platform implements.</exception>
    /// <exception cref="NotSupportedException">The key has no <see cref="KeyTypeDescriptor"/>.</exception>
    public string ComputeThumbprint(HashAlgorithmName hashAlgorithmName)
    {
        // Refuses MD5 and an empty name before any other check; only the exception is wanted (ADR-1571).
        _ = GetPermittedHashName(hashAlgorithmName);

        var descriptor = KeyTypeDescriptor
            ?? throw new NotSupportedException(
                $"A JWK thumbprint cannot be computed for the key type '{KeyType}' without its JsonWebKeyTypeDescriptor."
            );

        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false, 256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            foreach (var name in descriptor.ThumbprintMembers)
            {
                var value = GetMember(name)
                    ?? throw new InvalidOperationException(
                        $"The JWK is missing the required '{name}' member needed for its '{KeyType}' thumbprint."
                    );
                writer.WriteString(name, value);
            }

            writer.WriteEndObject();
        }

        using var hasher = CreateHasher(hashAlgorithmName);
        hasher.AppendData(buffer.WrittenSpan);
        var hash = hasher.GetHashAndReset();
        return BinaryTextEncoding.EncodeToString(hash, BinaryTextFormat.Base64UrlStrict);
    }

    /// <summary>
    /// Computes the <c>JWK Thumbprint URI</c> (RFC 9278) of this key using SHA-256, for example
    /// <c>urn:ietf:params:oauth:jwk-thumbprint:sha-256:…</c>.
    /// </summary>
    /// <returns>The thumbprint URI.</returns>
    public string ComputeThumbprintUri() => ComputeThumbprintUri(HashAlgorithmName.SHA256);

    /// <summary>
    /// Computes the <c>JWK Thumbprint URI</c> (RFC 9278) of this key using the given hash, naming the hash by its Hash
    /// Name String in the IANA Named Information Hash Algorithm Registry. The hashes named are
    /// <see cref="HashAlgorithmName.SHA256"/> (<c>sha-256</c>), <see cref="HashAlgorithmName.SHA384"/>
    /// (<c>sha-384</c>), <see cref="HashAlgorithmName.SHA512"/> (<c>sha-512</c>),
    /// <see cref="HashAlgorithmName.SHA3_256"/> (<c>sha3-256</c>), <see cref="HashAlgorithmName.SHA3_384"/>
    /// (<c>sha3-384</c>) and <see cref="HashAlgorithmName.SHA3_512"/> (<c>sha3-512</c>). Use
    /// <see cref="ComputeThumbprintUri(HashAlgorithmName, string)"/> for any other hash.
    /// </summary>
    /// <param name="hashAlgorithmName">The hash algorithm to use.</param>
    /// <returns>The thumbprint URI.</returns>
    /// <exception cref="ArgumentException">
    /// The hash algorithm has no name, is <c>MD5</c>, or is one of those listed that the platform does not implement.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// The hash algorithm is not one of those listed, or the key has no <see cref="KeyTypeDescriptor"/>.
    /// </exception>
    public string ComputeThumbprintUri(HashAlgorithmName hashAlgorithmName)
    {
        var name = GetPermittedHashName(hashAlgorithmName);
        if (!ThumbprintHashNames.TryGetValue(name, out var hashName))
        {
            throw new NotSupportedException(
                $"The hash algorithm '{hashAlgorithmName.Name}' has no known JWK Thumbprint URI name; pass its IANA hash name to ComputeThumbprintUri(HashAlgorithmName, string)."
            );
        }

        return ComputeThumbprintUri(hashAlgorithmName, hashName);
    }

    /// <summary>
    /// Computes the <c>JWK Thumbprint URI</c> (RFC 9278) of this key using the given hash, which the caller names by
    /// its Hash Name String in the IANA Named Information Hash Algorithm Registry. Use this overload for a hash that
    /// <see cref="ComputeThumbprintUri(HashAlgorithmName)"/> cannot name.
    /// </summary>
    /// <param name="hashAlgorithmName">The hash algorithm to use.</param>
    /// <param name="hashName">
    /// The Hash Name String of the hash algorithm, which must consist of URI unreserved characters (ASCII letters,
    /// digits, <c>-</c>, <c>.</c>, <c>_</c> and <c>~</c>).
    /// </param>
    /// <returns>The thumbprint URI.</returns>
    /// <exception cref="ArgumentException">
    /// The hash algorithm has no name, is <c>MD5</c> or is not one the platform implements, the hash name is empty or
    /// contains a character that is not a URI unreserved character, or the hash name differs from the registry name
    /// of a hash algorithm that has one.
    /// </exception>
    /// <exception cref="NotSupportedException">The key has no <see cref="KeyTypeDescriptor"/>.</exception>
    public string ComputeThumbprintUri(HashAlgorithmName hashAlgorithmName, string hashName)
    {
        var algorithm = GetPermittedHashName(hashAlgorithmName);
        ArgumentException.ThrowIfNullOrEmpty(hashName);

        foreach (var c in hashName)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '.' or '_' or '~'))
            {
                throw new ArgumentException(
                    $"The hash name '{hashName}' must consist of URI unreserved characters.",
                    nameof(hashName)
                );
            }
        }

        if (
            ThumbprintHashNames.TryGetValue(algorithm, out var registered)
            && !string.Equals(registered, hashName, StringComparison.Ordinal)
        )
        {
            throw new ArgumentException(
                $"The hash name '{hashName}' does not name the hash algorithm '{algorithm}', whose name is '{registered}'.",
                nameof(hashName)
            );
        }

        return $"{ThumbprintUriPrefix}{hashName}:{ComputeThumbprint(hashAlgorithmName)}";
    }

    /// <summary>
    /// Returns the underlying members as an immutable <see cref="JsonElement"/>.
    /// </summary>
    /// <returns>The JWK element.</returns>
    public JsonElement AsElement() => Element;

    /// <summary>
    /// Returns the JSON text representation of this key.
    /// </summary>
    /// <returns>The JWK JSON text.</returns>
    public string ToJsonString() => Element.GetRawText();

    /// <summary>
    /// Returns a text form that names this key by its <c>kty</c> and, when it has one, its <c>kid</c>, such as
    /// <c>JsonWebKey { kty = EC, kid = k1 }</c>, and shows none of its other members. <see cref="ToJsonString"/> returns
    /// the key's JSON text.
    /// </summary>
    /// <returns>The key's text form.</returns>
    public override string ToString() =>
        KeyId is { } keyId
            ? $"JsonWebKey {{ kty = {KeyType}, kid = {keyId} }}"
            : $"JsonWebKey {{ kty = {KeyType} }}";

    internal void WriteTo(Utf8JsonWriter writer) => Element.WriteTo(writer);

    private List<string>? GetStringArray(string name)
    {
        if (!Element.TryGetProperty(name, out var array) || array.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var arrayLength = array.GetArrayLength();
        var result = new List<string>(arrayLength);
        foreach (var item in array.EnumerateArray())
        {
            if (item.TryGetValue<string>(out var text))
                result.Add(text);
        }

        return result;
    }
}
