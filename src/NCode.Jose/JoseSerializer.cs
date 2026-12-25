// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Text.Unicode;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Disposables;
using NCode.Jose.Algorithms;
using NCode.Jose.Json;
using NCode.Jose.Telemetry;
using NCode.Secrets.Keys;

namespace NCode.Jose;

/// <summary>
/// Provides a default implementation for the <see cref="IJoseSerializer"/> interface.
/// </summary>
/// <param name="optionsAccessor">An accessor that provides <see cref="JoseSerializerOptions"/>.</param>
/// <param name="algorithmCollectionProvider">An <see cref="IAlgorithmCollectionProvider"/> that provides a collection
/// of <see cref="Algorithm"/> instances.</param>
/// <param name="metrics">The <see cref="JoseMetrics"/> that records each operation's duration and span.</param>
internal partial class JoseSerializer(
    IOptions<JoseSerializerOptions> optionsAccessor,
    IAlgorithmCollectionProvider algorithmCollectionProvider,
    JoseMetrics metrics
) : IJoseSerializer
{
    private const int JwsSegmentCount = 3;
    private const int JweSegmentCount = 5;

    /// <summary>
    /// Provides the ability to decode binary data from Base64Url encoding using memory pooling.
    /// </summary>
    /// <param name="chars">The base64url data to decode.</param>
    /// <param name="isSensitive">Indicates whether the buffer should be pinned during it's lifetime and securely zeroed
    /// when returned.</param>
    /// <param name="bytes">When this method returns, contains the decoded data.</param>
    /// <returns>An <see cref="IDisposable"/> that manages the lifetime of the lease.</returns>
    /// <exception cref="JoseException"><paramref name="chars"/> is not valid base64url.</exception>
    public static IDisposable DecodeBase64Url(
        ReadOnlySpan<char> chars,
        bool isSensitive,
        out ReadOnlySpan<byte> bytes
    )
    {
        try
        {
            var lease = BinaryTextEncoding.RentDecoded(
                chars,
                BinaryTextFormat.Base64UrlStrict,
                isSensitive,
                out Span<byte> decoded
            );
            bytes = decoded;
            return lease;
        }
        catch (FormatException exception)
        {
            throw InvalidBase64Url(exception);
        }
    }

    /// <summary>
    /// Provides the ability to decode binary data from Base64Url encoding using memory pooling, into a buffer that can
    /// live across an <c>await</c>.
    /// </summary>
    /// <param name="chars">The base64url data to decode.</param>
    /// <param name="isSensitive">Indicates whether the buffer should be pinned during it's lifetime and securely zeroed
    /// when returned.</param>
    /// <param name="bytes">When this method returns, contains the decoded data.</param>
    /// <returns>An <see cref="IDisposable"/> that manages the lifetime of the lease.</returns>
    /// <exception cref="JoseException"><paramref name="chars"/> is not valid base64url.</exception>
    internal static IDisposable DecodeBase64UrlToMemory(
        ReadOnlySpan<char> chars,
        bool isSensitive,
        out ReadOnlyMemory<byte> bytes
    )
    {
        try
        {
            var lease = BinaryTextEncoding.RentDecoded(
                chars,
                BinaryTextFormat.Base64UrlStrict,
                isSensitive,
                out Memory<byte> decoded
            );
            bytes = decoded;
            return lease;
        }
        catch (FormatException exception)
        {
            throw InvalidBase64Url(exception);
        }
    }

    /// <summary>
    /// Decodes binary data from Base64Url encoding into the specified buffer writer.
    /// </summary>
    /// <param name="chars">The base64url data to decode.</param>
    /// <param name="writer">The buffer writer that receives the decoded data.</param>
    /// <exception cref="JoseException"><paramref name="chars"/> is not valid base64url.</exception>
    internal static void DecodeBase64Url(ReadOnlySpan<char> chars, IBufferWriter<byte> writer)
    {
        try
        {
            BinaryTextEncoding.WriteDecoded(chars, BinaryTextFormat.Base64UrlStrict, writer);
        }
        catch (FormatException exception)
        {
            throw InvalidBase64Url(exception);
        }
    }

    private const string InvalidBase64UrlMessage =
        "The JOSE token contains a segment that is not valid base64url.";

    private static JoseException InvalidBase64Url(FormatException exception) =>
        new(InvalidBase64UrlMessage, exception);

    /// <summary>
    /// Gets the first item of a collection with a loop, so a per-token path allocates no LINQ enumerator.
    /// </summary>
    /// <typeparam name="T">The type of the items.</typeparam>
    /// <param name="items">The collection, which must hold an item.</param>
    /// <returns>The first item.</returns>
    /// <exception cref="InvalidOperationException"><paramref name="items"/> holds no item.</exception>
    private static T GetFirst<T>(IReadOnlyCollection<T> items)
    {
        // The loop returns on its first pass on purpose: it reads only the first item, with no LINQ call and no
        // enumerator kept past the call.
        foreach (var item in items)
        {
            return item;
        }

        throw new InvalidOperationException("The collection holds no item.");
    }

    /// <summary>
    /// Gets the first item of a collection with a loop, or <see langword="null"/> when it holds none.
    /// </summary>
    /// <typeparam name="T">The type of the items.</typeparam>
    /// <param name="items">The collection.</param>
    /// <returns>The first item, or <see langword="null"/> when <paramref name="items"/> holds no item.</returns>
    private static T? GetFirstOrDefault<T>(IReadOnlyCollection<T> items)
        where T : class
    {
        // The loop returns on its first pass on purpose: it reads only the first item, with no LINQ call and no
        // enumerator kept past the call.
        foreach (var item in items)
        {
            return item;
        }

        return null;
    }

    private JoseSerializerOptions JoseSerializerOptions { get; } = optionsAccessor.Value;

    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    private IAlgorithmCollection AlgorithmCollection => AlgorithmCollectionProvider.Collection;

    /// <summary>
    /// Gets the <see cref="JoseMetrics"/> that records each operation's duration and span.
    /// </summary>
    private JoseMetrics Metrics { get; } = metrics;

    private TAlgorithm AssertEnabled<TAlgorithm>(TAlgorithm algorithm)
        where TAlgorithm : Algorithm
    {
        var algorithmName = algorithm.Name;
        if (JoseSerializerOptions.DisabledAlgorithms.Contains(algorithmName))
            throw new JoseInvalidAlgorithmException(
                $"The algorithm '{algorithmName}' is disabled."
            );

        return algorithm;
    }

    /// <summary>
    /// Refuses a key whose type, size or curve the algorithm that a message's header names doesn't accept, before the
    /// key is used, so a message can't make a key serve an algorithm it wasn't made for.
    /// </summary>
    /// <param name="algorithm">The algorithm that the message's header names.</param>
    /// <param name="secretKey">The caller's key.</param>
    /// <exception cref="JoseInvalidAlgorithmException">The algorithm doesn't accept the key.</exception>
    // See ADR-1700. The message names the algorithm alone, never the key, and the check reads only the key and the
    // algorithm, so it reveals nothing about a JWE's encrypted key or ciphertext (RFC 7516 §11.5).
    private static void AssertKeyCompatible(KeyedAlgorithm algorithm, SecretKey secretKey)
    {
        if (!algorithm.IsKeyCompatible(secretKey))
            throw new JoseInvalidAlgorithmException(
                $"The key is not compatible with the algorithm '{algorithm.Name}'."
            );
    }

    /// <inheritdoc />
    public JoseToken Parse(string token)
    {
        if (IsJsonSerialized(token))
            return ParseJson(token);

        var tokenSpan = token.AsSpan();
        Span<Range> ranges = stackalloc Range[JweSegmentCount + 1];
        var count = tokenSpan.Split(ranges, '.');
        var protectionType = count switch
        {
            JwsSegmentCount => JoseProtectionTypes.Jws,
            JweSegmentCount => JoseProtectionTypes.Jwe,
            _ => throw new JoseException(
                "The specified value does not represent a valid JOSE token in compact form."
            ),
        };

        var segments = new ReadOnlyMemory<char>[count];
        for (var i = 0; i < count; i++)
            segments[i] = token.AsMemory(ranges[i]);

        var header = DeserializeHeader(segments[0].Span);
        return new CompactJoseToken(protectionType, header, token, segments);
    }

    /// <summary>
    /// Decodes a base64url-encoded JOSE header and parses its JSON.
    /// </summary>
    /// <param name="encodedHeader">The base64url-encoded header.</param>
    /// <returns>The header as a JSON element.</returns>
    /// <exception cref="JoseException">The header is not valid base64url, is not valid UTF-8, its text is not valid
    /// JSON, escapes a UTF-16 surrogate that is not half of a pair, or it is not a JSON object.</exception>
    // See ADR-1690 decision 8. System.Text.Json checks a string's UTF-8 and its escapes only when the string is read,
    // so the header is checked whole before any of its strings is read. A header is a JSON object (RFC 7515 §4,
    // RFC 7516 §4), and every reader of a header reads its members, so a header of another JSON kind is refused here,
    // before any of them reads it.
    private static JsonElement DeserializeHeader(ReadOnlySpan<char> encodedHeader)
    {
        using var _ = DecodeBase64Url(encodedHeader, isSensitive: false, out var utf8Json);
        // The checks stay separate, not JsonElements.IsWellFormed: each failure has its own message, and the parse
        // sits between them.
        if (!Utf8.IsValid(utf8Json))
            throw new JoseException("The JOSE header is not valid UTF-8.");

        JsonElement header;
        try
        {
            header = JsonElement.Parse(utf8Json);
        }
        catch (JsonException exception)
        {
            throw new JoseException("The JOSE header is not valid JSON.", exception);
        }

        if (JsonElements.HasUnpairedSurrogateEscape(utf8Json))
            throw new JoseException(
                "The JOSE header escapes a UTF-16 surrogate that is not half of a pair."
            );

        if (header.ValueKind != JsonValueKind.Object)
            throw new JoseException("The JOSE header is not a JSON object.");

        return header;
    }

    /// <summary>
    /// Decodes a token, verifying a JWS or decrypting a JWE, and writes its payload to a buffer.
    /// </summary>
    /// <param name="token">The token to verify or decrypt.</param>
    /// <param name="secretKey">The key that verifies or decrypts the token.</param>
    /// <param name="payload">The buffer that receives the payload.</param>
    /// <param name="cancellationToken">The token to cancel the decoding.</param>
    /// <returns>A task that completes when the payload is written.</returns>
    private async ValueTask DecodeTokenAsync(
        JoseToken token,
        SecretKey secretKey,
        IBufferWriter<byte> payload,
        CancellationToken cancellationToken
    )
    {
        switch (token)
        {
            case CompactJoseToken compactToken:
                await DecodeCompactAsync(compactToken, secretKey, payload, cancellationToken)
                    .ConfigureAwait(false);
                break;

            case JsonJoseToken jsonToken:
                await DecodeJsonAsync(jsonToken, secretKey, payload, cancellationToken)
                    .ConfigureAwait(false);
                break;

            default:
                var tokenTypeName = token.GetType().Name;
                throw new JoseException($"The token type '{tokenTypeName}' is not supported.");
        }
    }

    private async ValueTask DecodeCompactAsync(
        CompactJoseToken compactToken,
        SecretKey secretKey,
        IBufferWriter<byte> payload,
        CancellationToken cancellationToken
    )
    {
        switch (compactToken.ProtectionType)
        {
            case JoseProtectionTypes.Jws:
                DecodeJws(compactToken, secretKey, payload);
                break;

            case JoseProtectionTypes.Jwe:
                await DecryptJweAsync(compactToken, secretKey, payload, cancellationToken)
                    .ConfigureAwait(false);
                break;

            default:
                throw new InvalidOperationException();
        }
    }

    /// <inheritdoc />
    public async ValueTask<string> DecodeAsync(
        JoseToken token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    )
    {
        using var payloadBuffer = BufferFactory.CreatePooledBufferWriter(isSensitive: true);
        await DecodeAsync(token, secretKey, payloadBuffer, cancellationToken).ConfigureAwait(false);
        return DecodeUtf8(payloadBuffer.AsReadOnlySequence);
    }

    /// <inheritdoc />
    public ValueTask<string> DecodeAsync(
        string token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    )
    {
        var parsedToken = Parse(token);
        return DecodeAsync(parsedToken, secretKey, cancellationToken);
    }

    /// <summary>
    /// Decodes a verified or decrypted payload as UTF-8 text.
    /// </summary>
    /// <param name="byteSequence">The decoded payload.</param>
    /// <returns>The payload's text.</returns>
    /// <exception cref="JoseException">The payload is not valid UTF-8.</exception>
    // See ADR-1690 decision 8. The payload is checked before it is decoded, so no DecoderFallbackException, whose
    // message names the payload's bytes, leaves the decode.
    private static string DecodeUtf8(ReadOnlySequence<byte> byteSequence)
    {
        if (!IsValidUtf8(byteSequence))
            throw new JoseException("The JOSE payload is not valid UTF-8.");

        using var charBuffer = BufferFactory.CreatePooledBufferWriter<char>(isSensitive: true);
        SecureEncoding.UTF8.GetChars(byteSequence, charBuffer);
        return charBuffer.AsReadOnlySequence.ToString();
    }

    /// <inheritdoc />
    public ValueTask<T?> DeserializeAsync<T>(
        JoseToken token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    ) => DeserializeAsync<T>(token, secretKey, jsonOptions: null, cancellationToken);

    /// <inheritdoc />
    public async ValueTask<T?> DeserializeAsync<T>(
        JoseToken token,
        SecretKey secretKey,
        JsonSerializerOptions? jsonOptions,
        CancellationToken cancellationToken
    )
    {
        using var payloadBuffer = BufferFactory.CreatePooledBufferWriter(isSensitive: true);
        await DecodeAsync(token, secretKey, payloadBuffer, cancellationToken).ConfigureAwait(false);
        return Deserialize<T>(payloadBuffer.AsReadOnlySequence, jsonOptions);
    }

    /// <inheritdoc />
    public ValueTask<T?> DeserializeAsync<T>(
        string token,
        SecretKey secretKey,
        CancellationToken cancellationToken
    )
    {
        var parsedToken = Parse(token);
        return DeserializeAsync<T>(parsedToken, secretKey, jsonOptions: null, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<T?> DeserializeAsync<T>(
        string token,
        SecretKey secretKey,
        JsonSerializerOptions? jsonOptions,
        CancellationToken cancellationToken
    )
    {
        var parsedToken = Parse(token);
        return DeserializeAsync<T>(parsedToken, secretKey, jsonOptions, cancellationToken);
    }

    /// <summary>
    /// Deserializes the JSON of a decoded payload as <typeparamref name="T"/>.
    /// </summary>
    /// <param name="byteSequence">The decoded payload.</param>
    /// <param name="jsonOptions">The options to deserialize with, or <see langword="null"/> for the serializer's
    /// configured options.</param>
    /// <typeparam name="T">The type of the payload.</typeparam>
    /// <returns>The deserialized payload.</returns>
    /// <exception cref="JsonException">The payload is not valid UTF-8, escapes a UTF-16 surrogate that is not half of
    /// a pair, or is not JSON that <typeparamref name="T"/> reads.</exception>
    // System.Text.Json checks a string's UTF-8 and its escapes only when the string is read, so the payload is checked
    // whole before it is read, and no JsonElement it returns holds a string that throws when it is read.
    private T? Deserialize<T>(
        ReadOnlySequence<byte> byteSequence,
        JsonSerializerOptions? jsonOptions
    )
    {
        // The checks stay separate, not JsonElements.IsWellFormed, because each failure has its own message.
        if (!IsValidUtf8(byteSequence))
            throw new JsonException("The JOSE payload is not valid UTF-8.");

        if (JsonElements.HasUnpairedSurrogateEscape(byteSequence))
            throw new JsonException(
                "The JOSE payload escapes a UTF-16 surrogate that is not half of a pair."
            );

        var options = jsonOptions ?? JoseSerializerOptions.JsonSerializerOptions;
        var readerOptions = new JsonReaderOptions
        {
            AllowTrailingCommas = options.AllowTrailingCommas,
            CommentHandling = options.ReadCommentHandling,
            MaxDepth = options.MaxDepth,
        };
        var reader = new Utf8JsonReader(byteSequence, readerOptions);
        var typeInfo = GetJsonTypeInfo<T>(options);
        return JsonSerializer.Deserialize(ref reader, typeInfo);
    }

    /// <summary>
    /// Gets whether a sequence of bytes is valid UTF-8 as a whole, including a character that spans two segments.
    /// </summary>
    /// <param name="bytes">The bytes to check.</param>
    /// <returns><see langword="true"/> when the bytes are valid UTF-8; otherwise, <see langword="false"/>.</returns>
    // A sequence of several segments goes through one strict decoder a segment at a time, which carries a character
    // that spans two segments into the next, so the payload is never copied whole.
    internal static bool IsValidUtf8(ReadOnlySequence<byte> bytes)
    {
        if (bytes.IsSingleSegment)
            return Utf8.IsValid(bytes.FirstSpan);

        var decoder = SecureEncoding.UTF8.GetDecoder();
        Span<char> chars = stackalloc char[256];
        try
        {
            foreach (var segment in bytes)
            {
                var span = segment.Span;
                while (!span.IsEmpty)
                {
                    decoder.Convert(span, chars, flush: false, out var bytesUsed, out _, out _);
                    span = span[bytesUsed..];
                }
            }

            // Flushing refuses a character that the last segment leaves incomplete.
            decoder.Convert(ReadOnlySpan<byte>.Empty, chars, flush: true, out _, out _, out _);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
        finally
        {
            // A payload may carry secrets, so the text decoded from it is zeroed.
            CryptographicOperations.ZeroMemory(chars);
        }
    }

    /// <summary>
    /// Gets the JSON metadata of <typeparamref name="T"/> that the resolver of <paramref name="options"/> supplies,
    /// marking the options read-only first so that the metadata is cached.
    /// </summary>
    /// <param name="options">The options whose type information resolver supplies the metadata.</param>
    /// <typeparam name="T">The type to serialize or deserialize.</typeparam>
    /// <returns>The metadata of <typeparamref name="T"/>.</returns>
    /// <exception cref="InvalidOperationException"><paramref name="options"/> has no type information
    /// resolver.</exception>
    /// <exception cref="NotSupportedException">The resolver of <paramref name="options"/> supplies no metadata for
    /// <typeparamref name="T"/>.</exception>
    // See ADR-1647.
    internal static JsonTypeInfo<T> GetJsonTypeInfo<T>(JsonSerializerOptions options)
    {
        options.MakeReadOnly();
        return (JsonTypeInfo<T>)options.GetTypeInfo(typeof(T));
    }

    /// <summary>
    /// Verifies the signature of a JWS token against a detached payload.
    /// </summary>
    /// <param name="token">The token to verify.</param>
    /// <param name="secretKey">The key that verifies the signature.</param>
    /// <param name="detachedPayload">The detached payload the signature covers.</param>
    private void VerifyJwsToken(
        JoseToken token,
        SecretKey secretKey,
        ReadOnlySpan<byte> detachedPayload
    )
    {
        switch (token)
        {
            case CompactJoseToken compactToken:
                VerifyJwsCompact(compactToken, secretKey, detachedPayload);
                break;

            case JsonJoseToken jsonToken:
                VerifyJwsJson(jsonToken, secretKey, detachedPayload);
                break;

            default:
                var tokenTypeName = token.GetType().Name;
                throw new JoseException($"The token type '{tokenTypeName}' is not supported.");
        }
    }

    /// <inheritdoc />
    public void VerifyJws(JoseToken token, SecretKey secretKey, ReadOnlySpan<char> detachedPayload)
    {
        // A JWS payload may be a Nested JWT's plaintext, so it is rented as sensitive (ADR-1693).
        using var lease = SecureEncoding.UTF8.RentBytes(
            detachedPayload,
            isSensitive: true,
            out Span<byte> bytes
        );
        VerifyJws(token, secretKey, bytes);
    }

    /// <inheritdoc />
    public void VerifyJws<T>(JoseToken token, SecretKey secretKey, T detachedPayload) =>
        VerifyJws(token, secretKey, detachedPayload, jsonOptions: null);

    /// <inheritdoc />
    public void VerifyJws<T>(
        JoseToken token,
        SecretKey secretKey,
        T detachedPayload,
        JsonSerializerOptions? jsonOptions
    )
    {
        using var _ = SerializeToUtf8(detachedPayload, jsonOptions, out ReadOnlySpan<byte> bytes);
        VerifyJws(token, secretKey, bytes);
    }

    /// <inheritdoc />
    public void VerifyJws(string token, SecretKey secretKey, ReadOnlySpan<byte> detachedPayload)
    {
        var parsedToken = Parse(token);
        VerifyJws(parsedToken, secretKey, detachedPayload);
    }

    /// <inheritdoc />
    public void VerifyJws(string token, SecretKey secretKey, ReadOnlySpan<char> detachedPayload)
    {
        var parsedToken = Parse(token);
        VerifyJws(parsedToken, secretKey, detachedPayload);
    }

    /// <inheritdoc />
    public void VerifyJws<T>(string token, SecretKey secretKey, T detachedPayload)
    {
        var parsedToken = Parse(token);
        VerifyJws(parsedToken, secretKey, detachedPayload, jsonOptions: null);
    }

    /// <inheritdoc />
    public void VerifyJws<T>(
        string token,
        SecretKey secretKey,
        T detachedPayload,
        JsonSerializerOptions? jsonOptions
    )
    {
        var parsedToken = Parse(token);
        VerifyJws(parsedToken, secretKey, detachedPayload, jsonOptions);
    }

    /// <summary>
    /// Provides the ability to serialize a value to UTF8 using memory pooling. String values are encoded as UTF8 bytes.
    /// Objects are serialized as JSON.
    /// </summary>
    /// <param name="value">The value to serialize.</param>
    /// <param name="options">The options to control JSON serialization behavior.</param>
    /// <param name="bytes">When this method returns, contains the UTF8 bytes from the serialized value.</param>
    /// <typeparam name="T">The type of the value to serialize.</typeparam>
    /// <returns>An <see cref="IDisposable"/> that controls the lifetime of the serialized bytes from a memory
    /// pool.</returns>
    public IDisposable SerializeToUtf8<T>(
        T value,
        JsonSerializerOptions? options,
        out ReadOnlySpan<byte> bytes
    )
    {
        var lease = SerializeToUtf8(value, options, out ReadOnlyMemory<byte> memory);
        bytes = memory.Span;
        return lease;
    }

    /// <summary>
    /// Provides the ability to serialize a value to UTF8 using memory pooling, handing out the sensitive rental that
    /// holds the bytes, so a caller can keep them across an <c>await</c> without copying them. String values are
    /// encoded as UTF8 bytes. Objects are serialized as JSON.
    /// </summary>
    /// <param name="value">The value to serialize.</param>
    /// <param name="options">The options to control JSON serialization behavior.</param>
    /// <param name="bytes">When this method returns, contains the UTF8 bytes from the serialized value.</param>
    /// <typeparam name="T">The type of the value to serialize.</typeparam>
    /// <returns>An <see cref="IDisposable"/> that controls the lifetime of the serialized bytes from a memory
    /// pool.</returns>
    public IDisposable SerializeToUtf8<T>(
        T value,
        JsonSerializerOptions? options,
        out ReadOnlyMemory<byte> bytes
    )
    {
        if (value is string stringValue)
        {
            // A string value may be a JWE's plaintext or a JWS payload, so it is rented as sensitive (ADR-1693).
            var lease = SecureEncoding.UTF8.RentBytes(
                stringValue,
                isSensitive: true,
                out Memory<byte> memory
            );
            bytes = memory;
            return lease;
        }

        var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true, 1024);

        try
        {
            var typeInfo = GetJsonTypeInfo<T>(
                options ?? JoseSerializerOptions.JsonSerializerOptions
            );
            using (var writer = new Utf8JsonWriter(buffer))
            {
                JsonSerializer.Serialize(writer, value, typeInfo);
            }

            bytes = buffer.WrittenMemory;
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    private static void EncodeJose(
        bool b64,
        ReadOnlySequence<byte> bytes,
        IBufferWriter<char> writer
    )
    {
        if (b64)
        {
            using var lease = bytes.GetSpanLease(isSensitive: true);
            EncodeBase64Url(lease.Span, writer);
        }
        else
        {
            SecureEncoding.UTF8.GetChars(bytes, writer);
        }
    }

    /// <summary>
    /// Writes the base64url text, without padding, of <paramref name="bytes"/> to <paramref name="writer"/>.
    /// </summary>
    /// <param name="bytes">The bytes to encode; the caller owns and zeroes them.</param>
    /// <param name="writer">The writer that receives the characters.</param>
    private static void EncodeBase64Url(ReadOnlySpan<byte> bytes, IBufferWriter<char> writer)
    {
        BinaryTextEncoding.WriteEncoded(bytes, BinaryTextFormat.Base64UrlStrict, writer);
    }

    private IDisposable EncodeJose<T>(bool b64, T value, out ReadOnlySpan<char> chars)
    {
        using var _ = SerializeToUtf8(value, options: null, out ReadOnlySpan<byte> bytes);
        return EncodeJose(b64, bytes, out chars);
    }

    private static IDisposable EncodeJose(
        bool b64,
        ReadOnlySpan<byte> bytes,
        out ReadOnlySpan<char> chars
    )
    {
        var byteCount = bytes.Length;
        if (byteCount == 0)
        {
            chars = ReadOnlySpan<char>.Empty;
            return Disposable.Empty;
        }

        var buffer = BufferFactory.CreatePooledBufferWriter<char>(isSensitive: true);
        try
        {
            if (b64)
            {
                var charCount = BinaryTextEncoding.GetEncodedLength(
                    byteCount,
                    BinaryTextFormat.Base64UrlStrict
                );
                var span = buffer.GetSpan(charCount);

                var result = BinaryTextEncoding.TryEncode(
                    bytes,
                    BinaryTextFormat.Base64UrlStrict,
                    span,
                    out var charsWritten
                );
                buffer.Advance(charsWritten);
                Debug.Assert(result);

                chars = span[..charsWritten];
            }
            else
            {
                var charCount = SecureEncoding.UTF8.GetMaxCharCount(byteCount);
                var span = buffer.GetSpan(charCount);

                var charsWritten = SecureEncoding.UTF8.GetChars(bytes, span);
                buffer.Advance(charsWritten);

                chars = span[..charsWritten];
            }

            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    private static IDisposable Encode(
        Encoding encoding,
        ReadOnlySpan<char> chars,
        out ReadOnlySpan<byte> bytes
    )
    {
        var byteLease = encoding.RentBytes(chars, isSensitive: true, out Span<byte> span);
        bytes = span;
        return byteLease;
    }

    private static void WriteCompactSegment(
        ReadOnlySpan<char> chars,
        IBufferWriter<char> writer,
        bool addDot = true
    )
    {
        var charCount = chars.Length;
        var dotLength = addDot ? 1 : 0;

        var span = writer.GetSpan(charCount + dotLength);
        chars.CopyTo(span);

        if (addDot)
        {
            span[charCount] = '.';
        }

        writer.Advance(charCount + dotLength);
    }

    private static void WriteCompactSegment(
        ReadOnlySequence<byte> bytes,
        IBufferWriter<char> writer,
        bool addDot = true,
        bool b64 = true
    )
    {
        EncodeJose(b64, bytes, writer);

        if (addDot)
        {
            writer.GetSpan(1)[0] = '.';
            writer.Advance(1);
        }
    }

    private static ReadOnlySpan<char> WriteCompactSegment(
        ReadOnlySpan<byte> bytes,
        IBufferWriter<char> writer,
        bool addDot = true,
        bool b64 = true
    )
    {
        var byteCount = bytes.Length;
        var dotLength = addDot ? 1 : 0;

        int encodeCount;
        Span<char> chars;

        if (b64)
        {
            encodeCount = BinaryTextEncoding.GetEncodedLength(
                byteCount,
                BinaryTextFormat.Base64UrlStrict
            );
            chars = writer.GetSpan(encodeCount + dotLength);

            var result = BinaryTextEncoding.TryEncode(
                bytes,
                BinaryTextFormat.Base64UrlStrict,
                chars,
                out var charsWritten
            );
            Debug.Assert(result && charsWritten == encodeCount);
        }
        else
        {
            var maxCharCount = SecureEncoding.UTF8.GetMaxCharCount(byteCount);
            chars = writer.GetSpan(maxCharCount + dotLength);

            var charsWritten = SecureEncoding.UTF8.GetChars(bytes, chars);
            Debug.Assert(charsWritten <= maxCharCount);

            encodeCount = charsWritten;
        }

        if (addDot)
        {
            chars[encodeCount] = '.';
        }

        var totalLength = encodeCount + dotLength;
        writer.Advance(totalLength);
        return chars[..totalLength];
    }
}
