// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Text.Json;
using NCode.Buffers;

namespace NCode.Jose.Encoders;

/// <summary>
/// Provides an abstraction to encode a JOSE token.
/// </summary>
/// <param name="joseSerializer">The <see cref="JoseSerializer"/> instance.</param>
internal abstract class CommonJoseEncoder(JoseSerializer joseSerializer) : JoseEncoder
{
    /// <summary>
    /// Gets the <see cref="JoseSerializer"/> instance.
    /// </summary>
    protected JoseSerializer JoseSerializer { get; } = joseSerializer;

    /// <summary>
    /// Gets the <see cref="JsonSerializerOptions"/> used to serialize a strongly-typed payload.
    /// </summary>
    protected abstract JsonSerializerOptions? PayloadJsonOptions { get; }

    /// <summary>
    /// Gets a value indicating whether the token this encoder writes holds sensitive text, so the buffer that the
    /// <see cref="string"/> overloads write it to before they return it is a sensitive rental.
    /// </summary>
    protected abstract bool IsTokenSensitive { get; }

    /// <inheritdoc />
    public override async ValueTask<string> EncodeAsync<T>(
        T payload,
        CancellationToken cancellationToken
    )
    {
        using var tokenBuffer = BufferFactory.CreatePooledBufferWriter<char>(
            isSensitive: IsTokenSensitive
        );

        await EncodeAsync(tokenBuffer, payload, cancellationToken).ConfigureAwait(false);

        return tokenBuffer.AsReadOnlySequence.ToString();
    }

    /// <inheritdoc />
    public override async ValueTask EncodeAsync<T>(
        IBufferWriter<char> tokenWriter,
        T payload,
        CancellationToken cancellationToken
    )
    {
        using var _ = SerializePayload(payload, out var payloadBytes);

        await EncodeAsync(tokenWriter, payloadBytes, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public override async ValueTask<string> EncodeAsync(
        string payload,
        CancellationToken cancellationToken
    )
    {
        using var tokenBuffer = BufferFactory.CreatePooledBufferWriter<char>(
            isSensitive: IsTokenSensitive
        );

        var payloadMemory = payload.AsMemory();
        await EncodeAsync(tokenBuffer, payloadMemory, cancellationToken).ConfigureAwait(false);

        return tokenBuffer.AsReadOnlySequence.ToString();
    }

    /// <inheritdoc />
    public override ValueTask EncodeAsync(
        IBufferWriter<char> tokenWriter,
        string payload,
        CancellationToken cancellationToken
    )
    {
        var payloadMemory = payload.AsMemory();
        return EncodeAsync(tokenWriter, payloadMemory, cancellationToken);
    }

    /// <inheritdoc />
    public override async ValueTask<string> EncodeAsync(
        ReadOnlyMemory<char> payload,
        CancellationToken cancellationToken
    )
    {
        using var tokenBuffer = BufferFactory.CreatePooledBufferWriter<char>(
            isSensitive: IsTokenSensitive
        );

        await EncodeAsync(tokenBuffer, payload, cancellationToken).ConfigureAwait(false);

        return tokenBuffer.AsReadOnlySequence.ToString();
    }

    /// <inheritdoc />
    public override async ValueTask EncodeAsync(
        IBufferWriter<char> tokenWriter,
        ReadOnlyMemory<char> payload,
        CancellationToken cancellationToken
    )
    {
        using var _ = EncodeUtf8(payload.Span, out var payloadBytes);

        await EncodeAsync(tokenWriter, payloadBytes, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public override async ValueTask<string> EncodeAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken
    )
    {
        using var tokenBuffer = BufferFactory.CreatePooledBufferWriter<char>(
            isSensitive: IsTokenSensitive
        );

        await EncodeAsync(tokenBuffer, payload, cancellationToken).ConfigureAwait(false);

        return tokenBuffer.AsReadOnlySequence.ToString();
    }

    private IDisposable SerializePayload<T>(T payload, out ReadOnlyMemory<byte> bytes)
    {
        using var serialized = JoseSerializer.SerializeToUtf8(
            payload,
            PayloadJsonOptions,
            out var serializedBytes
        );

        var lease = BufferFactory.Rent(
            serializedBytes.Length,
            isSensitive: true,
            out Memory<byte> memory
        );
        serializedBytes.CopyTo(memory.Span);

        bytes = memory;
        return lease;
    }

    /// <summary>
    /// Encodes text as UTF-8 into a sensitive rental, since the text is a JWE's plaintext or a JWS payload.
    /// </summary>
    /// <param name="payload">The text to encode.</param>
    /// <param name="bytes">The encoded bytes, which stay valid until the returned lease is disposed.</param>
    /// <returns>The lease that zeroes the bytes and returns them to the pool when it is disposed.</returns>
    private static IDisposable EncodeUtf8(
        ReadOnlySpan<char> payload,
        out ReadOnlyMemory<byte> bytes
    )
    {
        // The payload is a JWE's plaintext, or a JWS payload that may be a Nested JWT's plaintext, so it is rented as
        // sensitive (ADR-1693).
        var lease = SecureEncoding.UTF8.RentBytes(
            payload,
            isSensitive: true,
            out Memory<byte> memory
        );

        bytes = memory;
        return lease;
    }
}
