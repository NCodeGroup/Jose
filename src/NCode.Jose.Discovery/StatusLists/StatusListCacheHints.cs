// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using System.Text.Json;
using System.Text.Unicode;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cwt;
using NCode.Jose.Json;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Discovery.StatusLists;

/// <summary>
/// The <c>exp</c> and <c>ttl</c> claims of a status list token, read without verifying the token: they bound only how
/// long the token is kept, so a forged value moves the next fetch and never makes a list count.
/// </summary>
/// <param name="ExpiresAt">The <c>exp</c> claim, or <see langword="null"/> when the token has none.</param>
/// <param name="TimeToLive">The <c>ttl</c> claim, or <see langword="null"/> when the token has none.</param>
// See ADR-1676 decision 4.
internal readonly record struct StatusListCacheHints(
    DateTimeOffset? ExpiresAt,
    TimeSpan? TimeToLive
)
{
    /// <summary>
    /// Reads the cache hints of a status list token.
    /// </summary>
    /// <param name="token">The token as received: a compact JWT in UTF-8, or a CWT, read where it is.</param>
    /// <param name="mediaType">The media type of the token: the JWT form for
    /// <see cref="StatusListToken.JwtMediaType"/>, and the CWT form otherwise.</param>
    /// <param name="hints">The hints, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the claims are readable, an absent claim reading as <see langword="null"/>;
    /// <see langword="false"/> for anything malformed.</returns>
    public static bool TryRead(
        ReadOnlyMemory<byte> token,
        string mediaType,
        out StatusListCacheHints hints
    )
    {
        var isJwt = string.Equals(
            mediaType,
            StatusListToken.JwtMediaType,
            StringComparison.Ordinal
        );
        return isJwt ? TryReadJwt(token.Span, out hints) : TryReadCwt(token, out hints);
    }

    /// <summary>
    /// Reads the claims of a compact JWT: exactly three dot-separated parts, the second the base64url payload.
    /// </summary>
    /// <param name="token">The compact JWT in UTF-8.</param>
    /// <param name="hints">The hints, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the payload is a JSON object with readable claims.</returns>
    private static bool TryReadJwt(ReadOnlySpan<byte> token, out StatusListCacheHints hints)
    {
        hints = default;

        var first = token.IndexOf((byte)'.');
        if (first < 0)
        {
            return false;
        }

        var rest = token[(first + 1)..];
        var second = rest.IndexOf((byte)'.');
        if (second < 0)
        {
            return false;
        }

        var payload = rest[..second];
        var signature = rest[(second + 1)..];
        if (payload.IsEmpty || signature.IndexOf((byte)'.') >= 0)
        {
            return false;
        }

        try
        {
            var length = BinaryTextEncoding.GetDecodedLength(
                payload.Length,
                BinaryTextFormat.Base64UrlStrict
            );
            using var lease = BufferFactory.Rent(length, isSensitive: false, out Span<byte> buffer);
            if (
                !BinaryTextEncoding.TryDecodeUtf8(
                    payload,
                    BinaryTextFormat.Base64UrlStrict,
                    buffer,
                    out _
                )
            )
            {
                return false;
            }

            // System.Text.Json checks a string's UTF-8 and its escapes only when the string is read, so a payload that
            // is not valid UTF-8, or that escapes an unpaired surrogate, is refused before it is parsed.
            if (!Utf8.IsValid(buffer) || JsonElements.HasUnpairedSurrogateEscape(buffer))
            {
                return false;
            }

            var json = JsonElement.Parse(buffer);
            return TryReadJson(json, out hints);
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            hints = default;
            return false;
        }
    }

    /// <summary>
    /// Reads the <c>exp</c> and <c>ttl</c> members of a JWT payload.
    /// </summary>
    /// <param name="payload">The payload.</param>
    /// <param name="hints">The hints, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the payload is an object whose present claims are readable.</returns>
    private static bool TryReadJson(JsonElement payload, out StatusListCacheHints hints)
    {
        hints = default;
        if (payload.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        DateTimeOffset? expiresAt = null;
        if (payload.TryGetProperty(JoseClaimNames.Payload.Exp, out _))
        {
            if (
                !payload.TryGetPropertyWholeInt64(JoseClaimNames.Payload.Exp, out var seconds)
                || !DateCoercion.TryFromNumericDate(seconds, out var instant)
            )
            {
                return false;
            }

            expiresAt = instant;
        }

        TimeSpan? timeToLive = null;
        if (payload.TryGetProperty(JoseClaimNames.Payload.Ttl, out _))
        {
            if (
                !payload.TryGetPropertyWholeInt64(JoseClaimNames.Payload.Ttl, out var seconds)
                || !StatusListToken.TryGetTimeToLive(seconds, out var span)
            )
            {
                return false;
            }

            timeToLive = span;
        }

        hints = new StatusListCacheHints(expiresAt, timeToLive);
        return true;
    }

    /// <summary>
    /// Reads the claims of a CWT: a <c>COSE_Sign1</c> or <c>COSE_Mac0</c> under no tag, or under the CWT tag and the
    /// tag of its type, in strict CBOR with nothing after the message.
    /// </summary>
    /// <param name="token">The CWT.</param>
    /// <param name="hints">The hints, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the claims set is a map with readable claims.</returns>
    private static bool TryReadCwt(ReadOnlyMemory<byte> token, out StatusListCacheHints hints)
    {
        hints = default;

        try
        {
            var reader = new CborReader(token, CborConformanceMode.Strict);
            while (reader.PeekState() == CborReaderState.Tag)
            {
                var tag = (ulong)reader.ReadTag();
                if (tag is not (CwtConstants.Tag or CoseTags.Sign1 or CoseTags.Mac0))
                {
                    return false;
                }
            }

            if (reader.PeekState() != CborReaderState.StartArray)
            {
                return false;
            }

            var length = reader.ReadStartArray();
            if (length != 4)
            {
                return false;
            }

            reader.SkipValue();
            reader.SkipValue();
            if (reader.PeekState() != CborReaderState.ByteString)
            {
                return false;
            }

            var claims = reader.ReadDefiniteLengthByteString();
            reader.SkipValue();
            reader.ReadEndArray();
            if (reader.BytesRemaining != 0)
            {
                return false;
            }

            return TryReadCbor(claims, out hints);
        }
        catch (Exception exception)
            when (exception
                    is CborContentException
                        or InvalidOperationException
                        or OverflowException
            )
        {
            hints = default;
            return false;
        }
    }

    /// <summary>
    /// Reads the <c>exp</c> and <c>ttl</c> claims of a CWT claims set, in strict CBOR with nothing after the map.
    /// </summary>
    /// <param name="claims">The encoded claims set.</param>
    /// <param name="hints">The hints, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the claims set is a map whose present claims are readable.</returns>
    /// <exception cref="CborContentException">The claims set is not well-formed CBOR.</exception>
    /// <exception cref="InvalidOperationException">The reader is not at the value it expects.</exception>
    /// <exception cref="OverflowException">An integer does not fit 64 bits.</exception>
    private static bool TryReadCbor(ReadOnlyMemory<byte> claims, out StatusListCacheHints hints)
    {
        hints = default;

        var reader = new CborReader(claims, CborConformanceMode.Strict);
        if (reader.PeekState() != CborReaderState.StartMap)
        {
            return false;
        }

        reader.ReadStartMap();
        DateTimeOffset? expiresAt = null;
        TimeSpan? timeToLive = null;
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            var keyState = reader.PeekState();
            if (
                keyState is not (CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger)
            )
            {
                reader.SkipValue();
                reader.SkipValue();
                continue;
            }

            var key = reader.ReadInt64();
            if (key == CwtClaimKeys.ExpirationTime)
            {
                if (!TryReadNumericDate(reader, out var instant))
                {
                    return false;
                }

                expiresAt = instant;
            }
            else if (key == CwtClaimKeys.TimeToLive)
            {
                if (reader.PeekState() != CborReaderState.UnsignedInteger)
                {
                    return false;
                }

                var seconds = reader.ReadInt64();
                if (!StatusListToken.TryGetTimeToLive(seconds, out var span))
                {
                    return false;
                }

                timeToLive = span;
            }
            else
            {
                reader.SkipValue();
            }
        }

        reader.ReadEndMap();
        if (reader.BytesRemaining != 0)
        {
            return false;
        }

        hints = new StatusListCacheHints(expiresAt, timeToLive);
        return true;
    }

    /// <summary>
    /// Reads a numeric date: an integer, or a half, single or double precision float, as seconds since the epoch.
    /// </summary>
    /// <param name="reader">The reader, positioned at the value.</param>
    /// <param name="instant">The instant, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the value is a numeric date within the range of a
    /// <see cref="DateTimeOffset"/>.</returns>
    /// <exception cref="OverflowException">An integer does not fit 64 bits.</exception>
    private static bool TryReadNumericDate(CborReader reader, out DateTimeOffset instant)
    {
        instant = default;

        switch (reader.PeekState())
        {
            case CborReaderState.UnsignedInteger:
            case CborReaderState.NegativeInteger:
                var seconds = reader.ReadInt64();
                return DateCoercion.TryFromNumericDate(seconds, out instant);
            case CborReaderState.HalfPrecisionFloat:
                var half = (double)reader.ReadHalf();
                return DateCoercion.TryFromNumericDate(half, out instant);
            case CborReaderState.SinglePrecisionFloat:
                var single = (double)reader.ReadSingle();
                return DateCoercion.TryFromNumericDate(single, out instant);
            case CborReaderState.DoublePrecisionFloat:
                var fractional = reader.ReadDouble();
                return DateCoercion.TryFromNumericDate(fractional, out instant);
            default:
                return false;
        }
    }
}
