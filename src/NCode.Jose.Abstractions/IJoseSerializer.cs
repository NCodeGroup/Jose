// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text.Json;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Jose;

/// <summary>
/// Provides the ability to encode and decode JWT values using JSON Object Signing and Encryption (JOSE).
/// </summary>
/// <remarks>
/// All decode, deserialize, and verify operations are centered on the parsed <see cref="JoseToken"/>: parse once (which
/// also exposes the JOSE <see cref="JoseToken.Header"/> before validation/decryption), then operate on the token.
/// One-shot overloads that accept a raw token <see cref="string"/> are provided for convenience. The header is always
/// read from <see cref="JoseToken.Header"/> rather than returned via <c>out</c> parameters.
/// </remarks>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public interface IJoseSerializer
{
    /// <summary>
    /// Parses a JSON Web Token (JWT) and returns the parsed token. Both the compact and JSON (flattened/general)
    /// serializations, and both JWS and JWE protection, are supported. The main purpose of this method is to extract
    /// the JOSE header (via <see cref="JoseToken.Header"/>) before validation/decryption.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to parse.</param>
    /// <returns>The parsed <see cref="JoseToken"/>.</returns>
    /// <exception cref="JoseException">The token is malformed, such as one whose header or JSON serialization is not
    /// valid JSON or escapes a UTF-16 surrogate that is not half of a pair, or whose header is not valid base64url, not
    /// valid UTF-8 or not a JSON object, or its JSON serialization carries more signatures or recipients than the
    /// options allow.</exception>
    JoseToken Parse(string token);

    /// <summary>
    /// Validates a JSON Web Token (JWT) and writes the decoded payload to the specified buffer. A JWS decodes
    /// synchronously, so its task is already completed; a JWE unwraps its content key asynchronously, through the key
    /// management service of a remote key.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to decode and validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation/decryption.</param>
    /// <param name="payload">The destination buffer that receives the decoded payload.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    // See ADR-1575.
    ValueTask DecodeAsync(
        JoseToken token,
        SecretKey secretKey,
        IBufferWriter<byte> payload,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Validates a JSON Web Token (JWT) and returns the decoded payload as a <see cref="string"/>. A JWS decodes
    /// synchronously, so its task is already completed; a JWE unwraps its content key asynchronously, through the key
    /// management service of a remote key.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to decode and validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation/decryption.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The decoded payload from the JSON Web Token (JWT).</returns>
    /// <exception cref="JoseException">The token fails to verify or decrypt, or its payload is not valid UTF-8.
    /// </exception>
    // See ADR-1575.
    ValueTask<string> DecodeAsync(
        JoseToken token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Parses, validates, and returns the decoded payload of a JSON Web Token (JWT) as a <see cref="string"/>. A JWS
    /// decodes synchronously, so its task is already completed; a JWE unwraps its content key asynchronously, through
    /// the key management service of a remote key.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to decode and validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation/decryption.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The decoded payload from the JSON Web Token (JWT).</returns>
    /// <exception cref="JoseException">The token is malformed, fails to verify or decrypt, or its payload is not valid
    /// UTF-8.</exception>
    // See ADR-1575.
    ValueTask<string> DecodeAsync(
        string token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Validates a JSON Web Token (JWT) and returns the deserialized payload using the serializer's configured options.
    /// A JWS decodes synchronously, so its task is already completed; a JWE unwraps its content key asynchronously,
    /// through the key management service of a remote key.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to deserialize and validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation/decryption.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <typeparam name="T">The type of the payload to deserialize.</typeparam>
    /// <returns>The deserialized payload from the JSON Web Token (JWT).</returns>
    /// <exception cref="NotSupportedException">No resolver of the serializer's configured options supplies
    /// <typeparamref name="T"/>.</exception>
    /// <exception cref="JsonException">The payload is not valid UTF-8, escapes a UTF-16 surrogate that is not half of
    /// a pair, or is not JSON that <typeparamref name="T"/> reads.</exception>
    // See ADR-1575.
    ValueTask<T?> DeserializeAsync<T>(
        JoseToken token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Validates a JSON Web Token (JWT) and returns the deserialized payload. A JWS decodes synchronously, so its task
    /// is already completed; a JWE unwraps its content key asynchronously, through the key management service of a
    /// remote key.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to deserialize and validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation/decryption.</param>
    /// <param name="jsonOptions">The options to control JSON deserialization behavior. Their resolver must supply
    /// <typeparamref name="T"/>, such as a source-generated context the caller adds to their
    /// <c>TypeInfoResolverChain</c>. When <c>null</c>, the serializer's configured options are used, which resolve the
    /// JOSE types alone unless the caller adds a resolver to them.</param>
    /// <exception cref="InvalidOperationException">The options in play have no type information resolver.</exception>
    /// <exception cref="NotSupportedException">No resolver of the options in play supplies <typeparamref name="T"/>.
    /// </exception>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <typeparam name="T">The type of the payload to deserialize.</typeparam>
    /// <returns>The deserialized payload from the JSON Web Token (JWT).</returns>
    /// <exception cref="JsonException">The payload is not valid UTF-8, escapes a UTF-16 surrogate that is not half of
    /// a pair, or is not JSON that <typeparamref name="T"/> reads.</exception>
    // See ADR-1575.
    ValueTask<T?> DeserializeAsync<T>(
        JoseToken token,
        SecretKey secretKey,
        JsonSerializerOptions? jsonOptions,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Parses, validates, and returns the deserialized payload of a JSON Web Token (JWT) using the serializer's
    /// configured options. A JWS decodes synchronously, so its task is already completed; a JWE unwraps its content key
    /// asynchronously, through the key management service of a remote key.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to deserialize and validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation/decryption.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <typeparam name="T">The type of the payload to deserialize.</typeparam>
    /// <returns>The deserialized payload from the JSON Web Token (JWT).</returns>
    /// <exception cref="NotSupportedException">No resolver of the serializer's configured options supplies
    /// <typeparamref name="T"/>.</exception>
    /// <exception cref="JsonException">The payload is not valid UTF-8, escapes a UTF-16 surrogate that is not half of
    /// a pair, or is not JSON that <typeparamref name="T"/> reads.</exception>
    // See ADR-1575.
    ValueTask<T?> DeserializeAsync<T>(
        string token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Parses, validates, and returns the deserialized payload of a JSON Web Token (JWT). A JWS decodes synchronously,
    /// so its task is already completed; a JWE unwraps its content key asynchronously, through the key management
    /// service of a remote key.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to deserialize and validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation/decryption.</param>
    /// <param name="jsonOptions">The options to control JSON deserialization behavior. Their resolver must supply
    /// <typeparamref name="T"/>, such as a source-generated context the caller adds to their
    /// <c>TypeInfoResolverChain</c>. When <c>null</c>, the serializer's configured options are used, which resolve the
    /// JOSE types alone unless the caller adds a resolver to them.</param>
    /// <exception cref="InvalidOperationException">The options in play have no type information resolver.</exception>
    /// <exception cref="NotSupportedException">No resolver of the options in play supplies <typeparamref name="T"/>.
    /// </exception>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <typeparam name="T">The type of the payload to deserialize.</typeparam>
    /// <returns>The deserialized payload from the JSON Web Token (JWT).</returns>
    /// <exception cref="JsonException">The payload is not valid UTF-8, escapes a UTF-16 surrogate that is not half of
    /// a pair, or is not JSON that <typeparamref name="T"/> reads.</exception>
    // See ADR-1575.
    ValueTask<T?> DeserializeAsync<T>(
        string token,
        SecretKey secretKey,
        JsonSerializerOptions? jsonOptions,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Validates a JWS-protected JSON Web Token (JWT) with a detached payload. This method does not support JWE (i.e.
    /// encrypted) tokens.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    void VerifyJws(JoseToken token, SecretKey secretKey, ReadOnlySpan<byte> detachedPayload);

    /// <summary>
    /// Validates a JWS-protected JSON Web Token (JWT) with a detached payload. This method does not support JWE (i.e.
    /// encrypted) tokens.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    void VerifyJws(JoseToken token, SecretKey secretKey, ReadOnlySpan<char> detachedPayload);

    /// <summary>
    /// Validates a JWS-protected JSON Web Token (JWT) with a strongly-typed detached payload using the serializer's
    /// configured options. This method does not support JWE (i.e. encrypted) tokens.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    /// <typeparam name="T">The type of the detached payload.</typeparam>
    /// <exception cref="NotSupportedException">No resolver of the serializer's configured options supplies
    /// <typeparamref name="T"/>.</exception>
    void VerifyJws<T>(JoseToken token, SecretKey secretKey, T detachedPayload);

    /// <summary>
    /// Validates a JWS-protected JSON Web Token (JWT) with a strongly-typed detached payload. This method does not
    /// support JWE (i.e. encrypted) tokens.
    /// </summary>
    /// <param name="token">The parsed <see cref="JoseToken"/> to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    /// <param name="jsonOptions">The options to control JSON serialization behavior. Their resolver must supply
    /// <typeparamref name="T"/>, such as a source-generated context the caller adds to their
    /// <c>TypeInfoResolverChain</c>. When <c>null</c>, the serializer's configured options are used, which resolve the
    /// JOSE types alone unless the caller adds a resolver to them.</param>
    /// <exception cref="InvalidOperationException">The options in play have no type information resolver.</exception>
    /// <exception cref="NotSupportedException">No resolver of the options in play supplies <typeparamref name="T"/>.
    /// </exception>
    /// <typeparam name="T">The type of the detached payload.</typeparam>
    void VerifyJws<T>(
        JoseToken token,
        SecretKey secretKey,
        T detachedPayload,
        JsonSerializerOptions? jsonOptions
    );

    /// <summary>
    /// Parses and validates a JWS-protected JSON Web Token (JWT) with a detached payload. This method does not support
    /// JWE (i.e. encrypted) tokens.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    void VerifyJws(string token, SecretKey secretKey, ReadOnlySpan<byte> detachedPayload);

    /// <summary>
    /// Parses and validates a JWS-protected JSON Web Token (JWT) with a detached payload. This method does not support
    /// JWE (i.e. encrypted) tokens.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    void VerifyJws(string token, SecretKey secretKey, ReadOnlySpan<char> detachedPayload);

    /// <summary>
    /// Parses and validates a JWS-protected JSON Web Token (JWT) with a strongly-typed detached payload using the
    /// serializer's configured options. This method does not support JWE (i.e. encrypted) tokens.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    /// <typeparam name="T">The type of the detached payload.</typeparam>
    /// <exception cref="NotSupportedException">No resolver of the serializer's configured options supplies
    /// <typeparamref name="T"/>.</exception>
    void VerifyJws<T>(string token, SecretKey secretKey, T detachedPayload);

    /// <summary>
    /// Parses and validates a JWS-protected JSON Web Token (JWT) with a strongly-typed detached payload. This method
    /// does not support JWE (i.e. encrypted) tokens.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to validate.</param>
    /// <param name="secretKey">The Key Encryption Key (KEK) to use for validation.</param>
    /// <param name="detachedPayload">The detached payload to validate.</param>
    /// <param name="jsonOptions">The options to control JSON serialization behavior. Their resolver must supply
    /// <typeparamref name="T"/>, such as a source-generated context the caller adds to their
    /// <c>TypeInfoResolverChain</c>. When <c>null</c>, the serializer's configured options are used, which resolve the
    /// JOSE types alone unless the caller adds a resolver to them.</param>
    /// <exception cref="InvalidOperationException">The options in play have no type information resolver.</exception>
    /// <exception cref="NotSupportedException">No resolver of the options in play supplies <typeparamref name="T"/>.
    /// </exception>
    /// <typeparam name="T">The type of the detached payload.</typeparam>
    void VerifyJws<T>(
        string token,
        SecretKey secretKey,
        T detachedPayload,
        JsonSerializerOptions? jsonOptions
    );

    /// <summary>
    /// Creates a new <see cref="JoseEncoder"/> with the specified signing parameters. The returned encoder is the
    /// single entry point for encoding JWS tokens, in any serialization format, and signs asynchronously so a key held
    /// by a remote key management service signs like a local key.
    /// </summary>
    /// <param name="signingParameters">The JOSE signing parameters.</param>
    /// <returns>The newly created <see cref="JoseEncoder"/> instance.</returns>
    JoseEncoder CreateEncoder(JoseSigningParameters signingParameters);

    /// <summary>
    /// Creates a new <see cref="JoseEncoder"/> with the specified encryption parameters. The returned encoder is the
    /// single entry point for encrypting JWE tokens, in any serialization format, and exposes the same asynchronous
    /// members as the signing encoder; the encryption completes synchronously.
    /// </summary>
    /// <param name="encryptionParameters">The JOSE encryption parameters.</param>
    /// <returns>The newly created <see cref="JoseEncoder"/> instance.</returns>
    JoseEncoder CreateEncoder(JoseEncryptionParameters encryptionParameters);
}
