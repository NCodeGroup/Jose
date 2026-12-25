// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Unicode;
using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Jose.Json;

/// <summary>
/// Provides shared, reusable <see cref="JsonElement"/> values and factories. These avoid the common pitfalls of
/// hand-rolling an "empty object" element: forgetting to <see cref="JsonElement.Clone"/> a value out of a
/// <see cref="JsonDocument"/> before it is disposed (which yields an <see cref="ObjectDisposedException"/> on later
/// access), and accidentally using a <see langword="default"/> element whose <see cref="JsonElement.ValueKind"/> is
/// <see cref="JsonValueKind.Undefined"/> rather than a well-formed object.
/// </summary>
[PublicAPI]
public static class JsonElements
{
    /// <summary>
    /// The most bytes an escape takes after its backslash: those of a surrogate pair's two escapes, such as
    /// <c>ud83d\ude00</c>.
    /// </summary>
    private const int MaxEscapeLength = 11;

    private static JsonElement EmptyObjectValue { get; } = JsonElement.Parse("{}");

    /// <summary>
    /// Gets a cached, immutable, detached <see cref="JsonElement"/> representing an empty JSON object (<c>{}</c>). The
    /// value is safe to share and re-use because it is cloned free of its owning <see cref="JsonDocument"/>.
    /// </summary>
    public static JsonElement EmptyObject => EmptyObjectValue;

    /// <summary>
    /// Gets whether UTF-8 JSON text escapes a UTF-16 surrogate that is not half of a pair: a high surrogate that no
    /// escape of a low surrogate follows at once, such as <c>"\ud800"</c>, or a low surrogate that no escape of a high
    /// surrogate comes right before, such as <c>"\udc00"</c>. <see cref="JsonElement"/> parses such a string or
    /// property name, yet a read of it, such as <see cref="JsonElement.GetString"/>, or a lookup of a property of its
    /// object, such as <see cref="JsonElement.TryGetProperty(string, out JsonElement)"/>, throws
    /// <see cref="InvalidOperationException"/>, so a reader of untrusted JSON refuses such text before it reads it. The
    /// two escapes of a pair, such as <c>"\ud83d\ude00"</c>, are one character.
    /// </summary>
    /// <param name="utf8Json">The UTF-8 JSON text, which holds no comment.</param>
    /// <returns><see langword="true"/> when the text escapes a surrogate that is not half of a pair; otherwise,
    /// <see langword="false"/>.</returns>
    // RFC 8259 §8.2 lets a JSON string escape a surrogate that is not half of a pair and leaves its reading
    // unpredictable, and System.Text.Json refuses one only when the string is read.
    public static bool HasUnpairedSurrogateEscape(ReadOnlySpan<byte> utf8Json)
    {
        var rest = utf8Json;
        var start = rest.IndexOf((byte)'\\');
        while (start >= 0)
        {
            rest = rest[(start + 1)..];
            var available = Math.Min(rest.Length, MaxEscapeLength);
            var length = ReadEscape(rest[..available]);
            if (length < 0)
                return true;

            rest = rest[length..];
            start = rest.IndexOf((byte)'\\');
        }

        return false;
    }

    /// <summary>
    /// Gets whether UTF-8 JSON text held in a sequence of segments escapes a UTF-16 surrogate that is not half of a
    /// pair, as <see cref="HasUnpairedSurrogateEscape(ReadOnlySpan{byte})"/> does for contiguous text, including an
    /// escape that spans two segments.
    /// </summary>
    /// <param name="utf8Json">The UTF-8 JSON text, which holds no comment.</param>
    /// <returns><see langword="true"/> when the text escapes a surrogate that is not half of a pair; otherwise,
    /// <see langword="false"/>.</returns>
    // The text may carry secrets, so it is never copied whole, and the bytes of an escape copied to read it are zeroed.
    public static bool HasUnpairedSurrogateEscape(ReadOnlySequence<byte> utf8Json)
    {
        if (utf8Json.IsSingleSegment)
            return HasUnpairedSurrogateEscape(utf8Json.FirstSpan);

        var reader = new SequenceReader<byte>(utf8Json);
        Span<byte> escape = stackalloc byte[MaxEscapeLength];
        try
        {
            while (reader.TryAdvanceTo((byte)'\\'))
            {
                var available = (int)Math.Min(reader.Remaining, MaxEscapeLength);
                var copied = escape[..available];
                reader.TryCopyTo(copied);
                var length = ReadEscape(copied);
                if (length < 0)
                    return true;

                reader.Advance(length);
            }

            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(escape);
        }
    }

    /// <summary>
    /// Gets whether UTF-8 JSON text is safe to parse and read: its bytes are valid UTF-8 and it escapes no UTF-16
    /// surrogate that is not half of a pair, as <see cref="HasUnpairedSurrogateEscape(ReadOnlySpan{byte})"/> checks.
    /// <see cref="JsonElement"/> checks a string's UTF-8 and its escapes only when the string is read, so a reader of
    /// untrusted JSON refuses text that fails this check before it parses it. It checks the encoding and the escapes
    /// alone, not the JSON grammar, which the parse that follows checks.
    /// </summary>
    /// <param name="utf8Json">The UTF-8 JSON text, which holds no comment.</param>
    /// <returns><see langword="true"/> when the text is valid UTF-8 and escapes no surrogate that is not half of a
    /// pair; otherwise, <see langword="false"/>.</returns>
    public static bool IsWellFormed(ReadOnlySpan<byte> utf8Json) =>
        Utf8.IsValid(utf8Json) && !HasUnpairedSurrogateEscape(utf8Json);

    /// <summary>
    /// Decodes base64url text, as RFC 4648 §5 defines it without padding, and parses the bytes as JSON once
    /// <see cref="IsWellFormed"/> accepts them, as a compact JWS segment or an SD-JWT disclosure is read.
    /// </summary>
    /// <param name="base64Url">The base64url text.</param>
    /// <param name="value">The parsed JSON value, of any kind, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the text decodes to well-formed JSON; otherwise,
    /// <see langword="false"/>.</returns>
    public static bool TryParseBase64UrlJson(ReadOnlySpan<char> base64Url, out JsonElement value)
    {
        value = default;
        try
        {
            using var lease = BinaryTextEncoding.RentDecoded(
                base64Url,
                BinaryTextFormat.Base64UrlStrict,
                isSensitive: false,
                out Span<byte> bytes
            );
            if (!IsWellFormed(bytes))
                return false;

            value = JsonElement.Parse(bytes);
            return true;
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            value = default;
            return false;
        }
    }

    /// <summary>
    /// Decodes base64url text held as UTF-8 bytes, as RFC 4648 §5 defines it without padding, and parses the decoded
    /// bytes as JSON once <see cref="IsWellFormed"/> accepts them, as
    /// <see cref="TryParseBase64UrlJson(ReadOnlySpan{char}, out JsonElement)"/> does for text held as characters.
    /// </summary>
    /// <param name="utf8Base64Url">The base64url text, as UTF-8 bytes.</param>
    /// <param name="value">The parsed JSON value, of any kind, when this method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the text decodes to well-formed JSON; otherwise,
    /// <see langword="false"/>.</returns>
    public static bool TryParseBase64UrlJson(
        ReadOnlySpan<byte> utf8Base64Url,
        out JsonElement value
    )
    {
        value = default;
        try
        {
            var length = BinaryTextEncoding.GetDecodedLength(
                utf8Base64Url.Length,
                BinaryTextFormat.Base64UrlStrict
            );
            using var lease = BufferFactory.Rent(length, isSensitive: false, out Span<byte> buffer);
            if (
                !BinaryTextEncoding.TryDecodeUtf8(
                    utf8Base64Url,
                    BinaryTextFormat.Base64UrlStrict,
                    buffer,
                    out var written
                )
            )
            {
                return false;
            }

            var bytes = buffer[..written];
            if (!IsWellFormed(bytes))
                return false;

            value = JsonElement.Parse(bytes);
            return true;
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            value = default;
            return false;
        }
    }

    /// <summary>
    /// Reads the escape that follows a backslash in JSON text.
    /// </summary>
    /// <param name="escape">The bytes after the backslash, at most <see cref="MaxEscapeLength"/> of them.</param>
    /// <returns>The number of bytes the escape takes after its backslash, or <c>-1</c> when it escapes a surrogate
    /// that is not half of a pair.</returns>
    private static int ReadEscape(ReadOnlySpan<byte> escape)
    {
        if (escape.IsEmpty)
            return 0;

        if (escape[0] != (byte)'u' || !TryReadCodeUnit(escape[1..], out var codeUnit))
            return 1;

        if (char.IsLowSurrogate(codeUnit))
            return -1;

        if (!char.IsHighSurrogate(codeUnit))
            return 5;

        var isPair =
            escape.Length == MaxEscapeLength
            && escape[5] == (byte)'\\'
            && escape[6] == (byte)'u'
            && TryReadCodeUnit(escape[7..], out var lowSurrogate)
            && char.IsLowSurrogate(lowSurrogate);
        return isPair ? MaxEscapeLength : -1;
    }

    /// <summary>
    /// Reads the four hexadecimal digits of a <c>\u</c> escape as a UTF-16 code unit.
    /// </summary>
    /// <param name="digits">The bytes after the <c>u</c> of the escape.</param>
    /// <param name="codeUnit">The code unit, when the method returns <see langword="true"/>.</param>
    /// <returns><see langword="true"/> when the bytes start with four hexadecimal digits; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool TryReadCodeUnit(ReadOnlySpan<byte> digits, out char codeUnit)
    {
        if (
            digits.Length >= 4
            && ushort.TryParse(
                digits[..4],
                NumberStyles.AllowHexSpecifier,
                CultureInfo.InvariantCulture,
                out var value
            )
        )
        {
            codeUnit = (char)value;
            return true;
        }

        codeUnit = default;
        return false;
    }

    private static bool TryConvertFromString<T>(
        JsonElement element,
        [MaybeNullWhen(false)] out T value
    )
    {
        if (typeof(T) == typeof(string))
        {
            var stringValue = element.GetString();
            if (stringValue is not null)
            {
                value = (T)(object)stringValue;
                return true;
            }
        }
        else if (
            (typeof(T) == typeof(DateTimeOffset) || typeof(T) == typeof(DateTimeOffset?))
            && TryGetDateTimeOffset(element, out var dateTimeOffsetValue)
        )
        {
            value = (T)(object)dateTimeOffsetValue;
            return true;
        }
        else if (
            (typeof(T) == typeof(DateTime) || typeof(T) == typeof(DateTime?))
            && TryGetDateTime(element, out var dateTimeValue)
        )
        {
            value = (T)(object)dateTimeValue;
            return true;
        }
        else if (
            (typeof(T) == typeof(Guid) || typeof(T) == typeof(Guid?))
            && TryGetGuid(element, out var guidValue)
        )
        {
            value = (T)(object)guidValue;
            return true;
        }
        else if (typeof(T) == typeof(byte[]) && TryGetBytes(element, out var bytesValue))
        {
            value = (T)(object)bytesValue;
            return true;
        }

        value = default;
        return false;
    }

    private static bool TryGetDateTimeOffset(JsonElement element, out DateTimeOffset value)
    {
        var text = element.GetString();
        return DateCoercion.TryParseDateTimeOffset(text, out value);
    }

    private static bool TryGetDateTime(JsonElement element, out DateTime value)
    {
        var text = element.GetString();
        return DateCoercion.TryParseDateTime(text, out value);
    }

    private static bool TryGetGuid(JsonElement element, out Guid value)
    {
        // Guid.TryParse accepts all standard Guid formats (D/N/B/P/X), not only the hyphenated form the strict
        // JsonElement.TryGetGuid reader allows — matching ObjectJsonConverter.
        var text = element.GetString();
        return Guid.TryParse(text, out value);
    }

    private static bool TryGetBytes(JsonElement element, [NotNullWhen(true)] out byte[]? value)
    {
        // Standard base64 (RFC 4648 §4).
        if (element.TryGetBytesFromBase64(out value))
        {
            return true;
        }

        // base64url (RFC 4648 §5), the JOSE/JWT encoding.
        var text = element.GetString();
        if (text is not null && BinaryTextEncoding.IsValid(text, BinaryTextFormat.Base64UrlStrict))
        {
            value = BinaryTextEncoding.DecodeToArray(text, BinaryTextFormat.Base64UrlStrict);
            return true;
        }

        value = null;
        return false;
    }

    private static bool TryConvertFromNumber<T>(
        JsonElement element,
        [MaybeNullWhen(false)] out T value
    )
    {
        if (
            (typeof(T) == typeof(sbyte) || typeof(T) == typeof(sbyte?))
            && element.TryGetSByte(out var sbyteValue)
        )
        {
            value = (T)(object)sbyteValue;
            return true;
        }

        if (
            (typeof(T) == typeof(byte) || typeof(T) == typeof(byte?))
            && element.TryGetByte(out var byteValue)
        )
        {
            value = (T)(object)byteValue;
            return true;
        }

        if (
            (typeof(T) == typeof(short) || typeof(T) == typeof(short?))
            && element.TryGetInt16(out var shortValue)
        )
        {
            value = (T)(object)shortValue;
            return true;
        }

        if (
            (typeof(T) == typeof(ushort) || typeof(T) == typeof(ushort?))
            && element.TryGetUInt16(out var ushortValue)
        )
        {
            value = (T)(object)ushortValue;
            return true;
        }

        if (
            (typeof(T) == typeof(int) || typeof(T) == typeof(int?))
            && element.TryGetInt32(out var intValue)
        )
        {
            value = (T)(object)intValue;
            return true;
        }

        if (
            (typeof(T) == typeof(uint) || typeof(T) == typeof(uint?))
            && element.TryGetUInt32(out var uintValue)
        )
        {
            value = (T)(object)uintValue;
            return true;
        }

        if (
            (typeof(T) == typeof(long) || typeof(T) == typeof(long?))
            && element.TryGetInt64(out var longValue)
        )
        {
            value = (T)(object)longValue;
            return true;
        }

        if (
            (typeof(T) == typeof(ulong) || typeof(T) == typeof(ulong?))
            && element.TryGetUInt64(out var ulongValue)
        )
        {
            value = (T)(object)ulongValue;
            return true;
        }

        if (
            (typeof(T) == typeof(float) || typeof(T) == typeof(float?))
            && element.TryGetSingle(out var floatValue)
        )
        {
            value = (T)(object)floatValue;
            return true;
        }

        if (
            (typeof(T) == typeof(double) || typeof(T) == typeof(double?))
            && element.TryGetDouble(out var doubleValue)
        )
        {
            value = (T)(object)doubleValue;
            return true;
        }

        if (
            (typeof(T) == typeof(decimal) || typeof(T) == typeof(decimal?))
            && element.TryGetDecimal(out var decimalValue)
        )
        {
            value = (T)(object)decimalValue;
            return true;
        }

        // RFC 7519 NumericDate: seconds since the Unix epoch (UTC), integer or fractional, range-guarded.
        if (
            (
                typeof(T) == typeof(DateTimeOffset)
                || typeof(T) == typeof(DateTimeOffset?)
                || typeof(T) == typeof(DateTime)
                || typeof(T) == typeof(DateTime?)
            ) && element.TryGetNumericDate(out var instant)
        )
        {
            return DateCoercion.TryConvertInstant(instant, out value);
        }

        value = default;
        return false;
    }

    extension(JsonElement jsonElement)
    {
        /// <summary>
        /// Parses one JSON value from UTF-8 text held in a sequence of segments, such as a buffered HTTP response body,
        /// into a detached <see cref="JsonElement"/> with nothing to dispose, as
        /// <see cref="JsonElement.Parse(string, JsonDocumentOptions)"/> does for contiguous text. It honors every
        /// <see cref="JsonDocumentOptions"/> member, as
        /// <see cref="JsonElement.Parse(ReadOnlySpan{byte}, JsonDocumentOptions)"/> does. The text must hold exactly
        /// one value (RFC 8259 §2): anything after it but whitespace is malformed.
        /// </summary>
        /// <param name="utf8Json">The UTF-8 JSON text.</param>
        /// <param name="options">The options that control the reader during parsing.</param>
        /// <returns>The parsed value.</returns>
        /// <exception cref="JsonException">The text is not one well-formed JSON value.</exception>
        public static JsonElement Parse(
            ReadOnlySequence<byte> utf8Json,
            JsonDocumentOptions options = default
        )
        {
            if (utf8Json.IsSingleSegment)
            {
                return JsonElement.Parse(utf8Json.FirstSpan, options);
            }

            // A response body may carry tokens, so the contiguous copy is sensitive.
            using var lease = utf8Json.GetSpanLease(isSensitive: true);
            return JsonElement.Parse(lease.Span, options);
        }

        /// <summary>
        /// Gets a value indicating whether this element is absent — its <see cref="JsonElement.ValueKind"/> is
        /// <see cref="JsonValueKind.Null"/> or <see cref="JsonValueKind.Undefined"/> — rather than a present value
        /// (which includes an empty object or array).
        /// </summary>
        public bool IsNullOrUndefined() =>
            jsonElement.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;

        /// <summary>
        /// Returns this element when it is present, or the shared <see cref="EmptyObject"/> when it is null or
        /// undefined. Useful at persistence boundaries where an absent JSON bag should round-trip as an empty object
        /// rather than a malformed <c>Undefined</c> element.
        /// </summary>
        public JsonElement OrEmptyObject() =>
            jsonElement.IsNullOrUndefined() ? EmptyObject : jsonElement;

        /// <summary>
        /// Attempts to get the value of a JSON property with the specified name, converting it to
        /// <typeparamref name="T"/>.
        /// </summary>
        /// <param name="propertyName">The name of the JSON property to get.</param>
        /// <param name="value">When this method returns, contains the value of the JSON property if it was successfully
        /// found and converted to <typeparamref name="T"/>.</param>
        /// <typeparam name="T">The target type the JSON property value is converted to. See
        /// <see cref="TryGetValue{T}"/> for the supported types.</typeparam>
        /// <returns><c>true</c> if the operation succeeded; otherwise, <c>false</c> if the JSON property wasn't found
        /// or the value wasn't able to be converted to <typeparamref name="T"/>.</returns>
        public bool TryGetPropertyValue<T>(string propertyName, [MaybeNullWhen(false)] out T value)
        {
            if (!jsonElement.TryGetProperty(propertyName, out var property))
            {
                value = default;
                return false;
            }

            return property.TryGetValue(out value);
        }

        /// <summary>
        /// Gets the string value of a JSON property with the specified name, or <see langword="null"/> when this
        /// element is not a JSON object or the property is missing or not a JSON string.
        /// </summary>
        /// <param name="propertyName">The name of the JSON property to get.</param>
        /// <returns>The property's string, which may be empty, or <see langword="null"/>.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="propertyName"/> is <c>null</c>.</exception>
        public string? GetStringOrNull(string propertyName)
        {
            ArgumentNullException.ThrowIfNull(propertyName);

            return
                jsonElement.ValueKind == JsonValueKind.Object
                && jsonElement.TryGetProperty(propertyName, out var property)
                && property.ValueKind == JsonValueKind.String
                ? property.GetString()
                : null;
        }

        /// <summary>
        /// Attempts to get the string value of a JSON property with the specified name when it is a non-empty JSON
        /// string.
        /// </summary>
        /// <param name="propertyName">The name of the JSON property to get.</param>
        /// <param name="value">When this method returns <see langword="true"/>, the property's string; otherwise
        /// <see langword="null"/>.</param>
        /// <returns><see langword="true"/> when this element is a JSON object whose property of that name is a
        /// non-empty JSON string; otherwise <see langword="false"/>.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="propertyName"/> is <c>null</c>.</exception>
        public bool TryGetNonEmptyString(string propertyName, [NotNullWhen(true)] out string? value)
        {
            value = jsonElement.GetStringOrNull(propertyName);
            if (string.IsNullOrEmpty(value))
            {
                value = null;
                return false;
            }

            return true;
        }

        /// <summary>
        /// Attempts to read the JSON property with the specified name as an RFC 7519 <c>NumericDate</c>. See
        /// <see cref="TryGetNumericDate"/>.
        /// </summary>
        /// <param name="propertyName">The name of the JSON property to read.</param>
        /// <param name="value">When this method returns <see langword="true"/>, contains the UTC instant.</param>
        /// <returns>
        /// <see langword="true"/> if the property exists and is a valid <c>NumericDate</c>; otherwise,
        /// <see langword="false"/>.
        /// </returns>
        public bool TryGetPropertyNumericDate(string propertyName, out DateTimeOffset value)
        {
            if (!jsonElement.TryGetProperty(propertyName, out var property))
            {
                value = default;
                return false;
            }

            return property.TryGetNumericDate(out value);
        }

        /// <summary>
        /// Attempts to read this JSON value as an RFC 7519 <c>NumericDate</c>: a JSON number (integer or fractional) of
        /// seconds since the Unix epoch, UTC. A JSON string is never a <c>NumericDate</c>, and a value outside the
        /// representable <see cref="DateTimeOffset"/> range fails rather than throwing. Read a JWT time claim
        /// (<c>exp</c>, <c>nbf</c>, <c>iat</c>, <c>auth_time</c>) with this, not with <see cref="TryGetValue{T}"/>,
        /// which also parses date strings.
        /// </summary>
        /// <param name="value">When this method returns <see langword="true"/>, contains the UTC instant.</param>
        /// <returns>
        /// <see langword="true"/> if this value is a valid <c>NumericDate</c>; otherwise, <see langword="false"/>.
        /// </returns>
        public bool TryGetNumericDate(out DateTimeOffset value)
        {
            if (jsonElement.ValueKind == JsonValueKind.Number)
            {
                if (jsonElement.TryGetInt64(out var seconds))
                    return DateCoercion.TryFromNumericDate(seconds, out value);

                if (jsonElement.TryGetDouble(out var fractionalSeconds))
                    return DateCoercion.TryFromNumericDate(fractionalSeconds, out value);
            }

            value = default;
            return false;
        }

        /// <summary>
        /// Attempts to read the JSON property with the specified name as a whole number within the range of an
        /// <see cref="int"/>. See <see cref="TryGetWholeInt32"/>.
        /// </summary>
        /// <param name="propertyName">The name of the JSON property to read.</param>
        /// <param name="value">When this method returns <see langword="true"/>, contains the whole number.</param>
        /// <returns>
        /// <see langword="true"/> if the property exists and is a whole number within the range of an
        /// <see cref="int"/>; otherwise, <see langword="false"/>.
        /// </returns>
        public bool TryGetPropertyWholeInt32(string propertyName, out int value)
        {
            if (!jsonElement.TryGetProperty(propertyName, out var property))
            {
                value = default;
                return false;
            }

            return property.TryGetWholeInt32(out value);
        }

        /// <summary>
        /// Attempts to read this JSON value as a whole number within the range of an <see cref="int"/>. JSON has one
        /// number type, so a whole value written <c>60</c>, <c>60.0</c> or <c>6e1</c> reads as 60. A non-zero fraction
        /// (<c>60.5</c>), a value outside the <see cref="int"/> range, a JSON string and any other value kind return
        /// <see langword="false"/> rather than throwing. Use it for a whole number a remote party sends, such as a
        /// lifetime in seconds.
        /// </summary>
        /// <param name="value">When this method returns <see langword="true"/>, contains the whole number.</param>
        /// <returns>
        /// <see langword="true"/> if this value is a whole number within the range of an <see cref="int"/>; otherwise,
        /// <see langword="false"/>.
        /// </returns>
        public bool TryGetWholeInt32(out int value)
        {
            if (jsonElement.ValueKind == JsonValueKind.Number)
            {
                if (jsonElement.TryGetInt32(out value))
                    return true;

                if (
                    jsonElement.TryGetDecimal(out var number)
                    && decimal.Truncate(number) == number
                    && number >= int.MinValue
                    && number <= int.MaxValue
                )
                {
                    value = (int)number;
                    return true;
                }
            }

            value = default;
            return false;
        }

        /// <summary>
        /// Attempts to read the JSON property with the specified name as a whole number within the range of a
        /// <see cref="long"/>. See <see cref="TryGetWholeInt64"/>.
        /// </summary>
        /// <param name="propertyName">The name of the JSON property to read.</param>
        /// <param name="value">When this method returns <see langword="true"/>, contains the whole number.</param>
        /// <returns>
        /// <see langword="true"/> if the property exists and is a whole number within the range of a
        /// <see cref="long"/>; otherwise, <see langword="false"/>.
        /// </returns>
        // See ADR-1563 decisions 3 and 6.
        public bool TryGetPropertyWholeInt64(string propertyName, out long value)
        {
            if (!jsonElement.TryGetProperty(propertyName, out var property))
            {
                value = default;
                return false;
            }

            return property.TryGetWholeInt64(out value);
        }

        /// <summary>
        /// Attempts to read this JSON value as a whole number within the range of a <see cref="long"/>. JSON has one
        /// number type, so a whole value written <c>60</c>, <c>60.0</c> or <c>6e1</c> reads as 60. A non-zero fraction
        /// (<c>60.5</c>), a value outside the <see cref="long"/> range, a JSON string and any other value kind return
        /// <see langword="false"/> rather than throwing. Use it for a whole number a remote party sends that may exceed
        /// an <see cref="int"/>, such as an index into a list.
        /// </summary>
        /// <param name="value">When this method returns <see langword="true"/>, contains the whole number.</param>
        /// <returns>
        /// <see langword="true"/> if this value is a whole number within the range of a <see cref="long"/>; otherwise,
        /// <see langword="false"/>.
        /// </returns>
        // See ADR-1563 decisions 3 and 6.
        public bool TryGetWholeInt64(out long value)
        {
            if (jsonElement.ValueKind == JsonValueKind.Number)
            {
                if (jsonElement.TryGetInt64(out value))
                    return true;

                if (
                    jsonElement.TryGetDecimal(out var number)
                    && decimal.Truncate(number) == number
                    && number >= long.MinValue
                    && number <= long.MaxValue
                )
                {
                    value = (long)number;
                    return true;
                }
            }

            value = default;
            return false;
        }

        /// <summary>
        /// Attempts to convert this JSON value to <typeparamref name="T"/>.
        /// </summary>
        /// <param name="value">When this method returns, contains the converted value if the conversion
        /// succeeded.</param>
        /// <typeparam name="T">
        /// The target type the JSON value is converted to. Supported types (and their <see cref="Nullable{T}"/>
        /// counterparts) are: <see cref="JsonElement"/> (returned as-is); <see cref="string"/>, <see cref="bool"/>,
        /// <see cref="Guid"/>, <see cref="DateTime"/>, <see cref="DateTimeOffset"/>, <see cref="byte"/>[]; the integer
        /// types <see cref="sbyte"/>, <see cref="byte"/>, <see cref="short"/>, <see cref="ushort"/>, <see cref="int"/>,
        /// <see cref="uint"/>, <see cref="long"/>, <see cref="ulong"/>; and the real types <see cref="float"/>,
        /// <see cref="double"/>, <see cref="decimal"/>. A JSON number requested as <see cref="DateTime"/> or
        /// <see cref="DateTimeOffset"/> is interpreted as an RFC 7519 <c>NumericDate</c> (integer or fractional Unix
        /// seconds, UTC; see <see cref="TryGetNumericDate"/>). A JSON string requested as a date/time or
        /// <see cref="Guid"/> is parsed leniently (any format the corresponding <c>TryParse</c> accepts, invariant
        /// culture), matching <see cref="ObjectJsonConverter"/>: a <c>Z</c>/UTC value is
        /// <see cref="DateTimeKind.Utc"/>, an explicit offset is <see cref="DateTimeKind.Local"/>, and a zone-less
        /// value is labeled <see cref="DateTimeKind.Utc"/> (never <see cref="DateTimeKind.Unspecified"/>). A
        /// <see cref="byte"/>[] is decoded from either base64 or base64url.
        /// </typeparam>
        /// <returns><c>true</c> if the value was converted to <typeparamref name="T"/>; otherwise,
        /// <c>false</c>.</returns>
        public bool TryGetValue<T>([MaybeNullWhen(false)] out T value)
        {
            // JsonElement (or object) is returned as-is, including Null/Undefined kinds.
            if (jsonElement is T self)
            {
                value = self;
                return true;
            }

            switch (jsonElement.ValueKind)
            {
                case JsonValueKind.String:
                    return TryConvertFromString(jsonElement, out value);

                case JsonValueKind.Number:
                    return TryConvertFromNumber(jsonElement, out value);

                case JsonValueKind.True:
                case JsonValueKind.False:
                    if (typeof(T) == typeof(bool) || typeof(T) == typeof(bool?))
                    {
                        value = (T)(object)jsonElement.GetBoolean();
                        return true;
                    }
                    break;
            }

            value = default;
            return false;
        }
    }
}
