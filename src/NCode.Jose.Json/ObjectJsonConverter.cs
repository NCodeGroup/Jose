// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Jose.Json;

/// <summary>
/// Provides the ability to deserialize JSON into a loosely-typed <see cref="object"/> graph — JSON objects become
/// <see cref="Dictionary{TKey,TValue}"/> of <see cref="string"/> to <see cref="object"/>, JSON arrays become
/// <see cref="List{T}"/> of <see cref="object"/>, and scalar values are mapped to a CLR type according to the
/// configured <see cref="ObjectJsonConverterOptions"/>.
/// </summary>
/// <remarks>
/// Scalar mapping, with the defaults from <see cref="ObjectJsonConverterOptions.Default"/>:
/// <list type="bullet">
/// <item><description><c>null</c> → <see langword="null"/>; <c>true</c>/<c>false</c> →
/// <see cref="bool"/>.</description></item>
/// <item><description>Integer numbers → the narrowest of <see cref="int"/>, <see cref="long"/>, <see cref="ulong"/>,
/// then <see cref="BigInteger"/> (see <see cref="ObjectJsonConverterOptions.Integer"/> /
/// <see cref="ObjectJsonConverterOptions.AllowBigInteger"/>).</description></item>
/// <item><description>Real numbers → <see cref="double"/> (see
/// <see cref="ObjectJsonConverterOptions.Real"/>).</description></item>
/// <item><description>Strings are coerced to the most specific matching CLR type — <see cref="DateTimeOffset"/>,
/// <see cref="Guid"/>, or a numeric type — falling back to <see cref="string"/> (see
/// <see cref="ObjectJsonConverterOptions.DateString"/>, <see cref="ObjectJsonConverterOptions.CoerceStringToGuid"/>,
/// and <see cref="ObjectJsonConverterOptions.CoerceStringToNumber"/>). Each coercion can be disabled for strict
/// round-trip fidelity.</description></item>
/// </list>
/// <para>
/// Because the target type is unknown when deserializing to <see cref="object"/>, a bare JSON number is inherently
/// ambiguous and is therefore never interpreted as an RFC 7519 <c>NumericDate</c> (Unix seconds). That interpretation
/// only applies where the caller supplies an explicit date target type — see
/// <see cref="JsonElements"/>.<c>TryGetValue&lt;T&gt;</c>.
/// </para>
/// </remarks>
/// <param name="options">The options that control how JSON scalar values are mapped to CLR types.</param>
/// <seealso href="/concepts/how-the-packages-fit-together/"/>
[PublicAPI]
public sealed class ObjectJsonConverter(ObjectJsonConverterOptions options) : JsonConverter<object>
{
    /// <summary>
    /// Gets a shared instance of <see cref="ObjectJsonConverter"/> configured with
    /// <see cref="ObjectJsonConverterOptions.Default"/>.
    /// </summary>
    public static ObjectJsonConverter Default { get; } = new(ObjectJsonConverterOptions.Default);

    private ObjectJsonConverterOptions Options { get; } = options;

    /// <inheritdoc />
    public override object? Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    ) =>
        reader.TokenType switch
        {
            JsonTokenType.Null => null,
            JsonTokenType.True or JsonTokenType.False => reader.GetBoolean(),
            JsonTokenType.Number => ReadNumber(ref reader),
            JsonTokenType.String => ReadString(ref reader),
            // Deserializing to the concrete container types (rather than object) routes through the built-in
            // dictionary/list converters, so this converter never re-enters itself with an unadvanced reader.
            JsonTokenType.StartObject => ReadObject(ref reader, options),
            JsonTokenType.StartArray => ReadArray(ref reader, options),
            _ => throw new JsonException(
                $"Unexpected JSON token '{reader.TokenType}' when reading an object value."
            ),
        };

    /// <summary>
    /// Reads a JSON object as a <see cref="Dictionary{TKey,TValue}"/> through the metadata that the resolver of
    /// <paramref name="options"/> supplies.
    /// </summary>
    /// <param name="reader">The reader, positioned on the object's start token.</param>
    /// <param name="options">The read-only options whose resolver supplies the dictionary's metadata.</param>
    /// <returns>The object's members.</returns>
    private static Dictionary<string, object?>? ReadObject(
        ref Utf8JsonReader reader,
        JsonSerializerOptions options
    )
    {
        var typeInfo =
            (JsonTypeInfo<Dictionary<string, object?>>)
                options.GetTypeInfo(typeof(Dictionary<string, object?>));
        return JsonSerializer.Deserialize(ref reader, typeInfo);
    }

    /// <summary>
    /// Reads a JSON array as a <see cref="List{T}"/> through the metadata that the resolver of
    /// <paramref name="options"/> supplies.
    /// </summary>
    /// <param name="reader">The reader, positioned on the array's start token.</param>
    /// <param name="options">The read-only options whose resolver supplies the list's metadata.</param>
    /// <returns>The array's elements.</returns>
    private static List<object?>? ReadArray(
        ref Utf8JsonReader reader,
        JsonSerializerOptions options
    )
    {
        var typeInfo = (JsonTypeInfo<List<object?>>)options.GetTypeInfo(typeof(List<object?>));
        return JsonSerializer.Deserialize(ref reader, typeInfo);
    }

    private object ReadNumber(ref Utf8JsonReader reader)
    {
        if (
            Options.Integer == ObjectJsonIntegerHandling.MostSpecific
            && reader.TryGetInt32(out var intValue)
        )
        {
            return intValue;
        }

        if (reader.TryGetInt64(out var longValue))
        {
            return longValue;
        }

        if (reader.TryGetUInt64(out var ulongValue))
        {
            return ulongValue;
        }

        if (Options.AllowBigInteger && TryGetBigInteger(ref reader, out var bigValue))
        {
            return bigValue;
        }

        return ReadReal(ref reader);
    }

    private object ReadReal(ref Utf8JsonReader reader)
    {
        if (
            Options.Real == ObjectJsonRealHandling.Decimal
            && reader.TryGetDecimal(out var decValue)
        )
        {
            return decValue;
        }

        if (reader.TryGetDouble(out var doubleValue))
        {
            return doubleValue;
        }

        if (reader.TryGetDecimal(out var decFallback))
        {
            return decFallback;
        }

        throw new JsonException("Unable to read the JSON number as a CLR numeric type.");
    }

    private static bool TryGetBigInteger(ref Utf8JsonReader reader, out BigInteger value)
    {
        if (!reader.HasValueSequence)
            return TryParseBigInteger(reader.ValueSpan, out value);

        using var lease = reader.ValueSequence.GetSpanLease(isSensitive: true);
        return TryParseBigInteger(lease.Span, out value);
    }

    /// <summary>
    /// Parses the UTF-8 text of a JSON number as a <see cref="BigInteger"/> when it is an integer.
    /// </summary>
    /// <param name="utf8">The UTF-8 text of the JSON number.</param>
    /// <param name="value">When this method returns <see langword="true"/>, the parsed integer.</param>
    /// <returns><see langword="true"/> when the number is an integer; otherwise, <see langword="false"/>.</returns>
    private static bool TryParseBigInteger(ReadOnlySpan<byte> utf8, out BigInteger value)
    {
        // A real number (fraction or exponent) is not a BigInteger.
        foreach (var b in utf8)
        {
            if (b is (byte)'.' or (byte)'e' or (byte)'E')
            {
                value = default;
                return false;
            }
        }

        var text = SecureEncoding.UTF8.GetString(utf8);
        return BigInteger.TryParse(
            text,
            NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out value
        );
    }

    private object ReadString(ref Utf8JsonReader reader)
    {
        var value = reader.GetString()
            ?? throw new JsonException("Unexpected null value for a JSON string token.");

        switch (Options.DateString)
        {
            case ObjectJsonDateStringHandling.DateTimeOffset
                when DateCoercion.TryParseDateTimeOffset(value, out var dateTimeOffset):
                return dateTimeOffset;

            case ObjectJsonDateStringHandling.DateTime
                when DateCoercion.TryParseDateTime(value, out var dateTime):
                return dateTime;
        }

        if (Options.CoerceStringToGuid && Guid.TryParse(value, out var guid))
        {
            return guid;
        }

        if (Options.CoerceStringToNumber && TryCoerceStringToNumber(value, out var number))
        {
            return number;
        }

        return value;
    }

    private bool TryCoerceStringToNumber(string value, [MaybeNullWhen(false)] out object number)
    {
        const NumberStyles integerStyles = NumberStyles.Integer | NumberStyles.AllowThousands;
        const NumberStyles realStyles = NumberStyles.Float | NumberStyles.AllowThousands;
        const NumberStyles decimalStyles = NumberStyles.Number | NumberStyles.AllowThousands;
        var culture = CultureInfo.InvariantCulture;

        if (
            Options.Integer == ObjectJsonIntegerHandling.MostSpecific
            && int.TryParse(value, integerStyles, culture, out var intValue)
        )
        {
            number = intValue;
            return true;
        }

        if (long.TryParse(value, integerStyles, culture, out var longValue))
        {
            number = longValue;
            return true;
        }

        if (ulong.TryParse(value, integerStyles, culture, out var ulongValue))
        {
            number = ulongValue;
            return true;
        }

        if (
            Options.AllowBigInteger
            && BigInteger.TryParse(value, NumberStyles.Integer, culture, out var bigValue)
        )
        {
            number = bigValue;
            return true;
        }

        if (
            Options.Real == ObjectJsonRealHandling.Decimal
            && decimal.TryParse(value, decimalStyles, culture, out var decValue)
        )
        {
            number = decValue;
            return true;
        }

        if (double.TryParse(value, realStyles, culture, out var doubleValue))
        {
            number = doubleValue;
            return true;
        }

        if (decimal.TryParse(value, decimalStyles, culture, out var decFallback))
        {
            number = decFallback;
            return true;
        }

        number = null;
        return false;
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, object value, JsonSerializerOptions options)
    {
        var type = value.GetType();

        // A bare System.Object has no members; serializing it by its own type would re-enter this converter
        // indefinitely, so emit an empty object — matching the built-in and Newtonsoft.Json behavior.
        if (type == typeof(object))
        {
            writer.WriteStartObject();
            writer.WriteEndObject();
            return;
        }

        // Read returns a BigInteger for an integer beyond ulong, and System.Text.Json has no converter for it, so it is
        // written as the JSON number that its invariant digits spell, and a decoded payload re-encodes as it was read.
        if (value is BigInteger bigInteger)
        {
            var digits = bigInteger.ToString(CultureInfo.InvariantCulture);
            writer.WriteRawValue(digits);
            return;
        }

        // Serializing by the concrete runtime type dispatches to that type's converter (built-in or custom), through
        // the metadata that the resolver of the options supplies.
        var typeInfo = options.GetTypeInfo(type);
        JsonSerializer.Serialize(writer, value, typeInfo);
    }
}
