// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Serialization;

namespace NCode.Jwk;

/// <summary>
/// Serializes a <see cref="JsonWebKeySet"/> to and from its RFC 7517 §5 JSON document form (<c>{ "keys": [ … ] }</c>).
/// A set the model refuses is reported as a <see cref="JsonException"/> whose message is the refusal's and whose inner
/// exception is the refusal's <see cref="ArgumentException"/>.
/// </summary>
// See ADR-1583.
internal sealed class JsonWebKeySetJsonConverter : JsonConverter<JsonWebKeySet>
{
    /// <inheritdoc />
    public override JsonWebKeySet Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    )
    {
        var element = JsonElement.ParseValue(ref reader);
        List<JsonWebKey> keys;
        try
        {
            keys = JsonWebKeySet.ReadKeys(element, [], paramName: null);
        }
        catch (ArgumentException exception)
        {
            throw new JsonException(exception.Message, exception);
        }
        return new JsonWebKeySet(keys);
    }

    /// <inheritdoc />
    public override void Write(
        Utf8JsonWriter writer,
        JsonWebKeySet value,
        JsonSerializerOptions options
    ) => value.WriteTo(writer);
}
