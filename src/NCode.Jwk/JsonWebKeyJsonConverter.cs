// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using System.Text.Json.Serialization;

namespace NCode.Jwk;

/// <summary>
/// Serializes a <see cref="JsonWebKey"/> to and from its RFC 7517 JSON object form. A key the model refuses is reported
/// as a <see cref="JsonException"/> whose message is the refusal's and whose inner exception is the refusal's
/// <see cref="ArgumentException"/>.
/// </summary>
// See ADR-1583.
internal sealed class JsonWebKeyJsonConverter : JsonConverter<JsonWebKey>
{
    /// <inheritdoc />
    public override JsonWebKey Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    )
    {
        var element = JsonElement.ParseValue(ref reader);
        try
        {
            return new(element, keyTypeDescriptor: null, paramName: null);
        }
        catch (ArgumentException exception)
        {
            throw new JsonException(exception.Message, exception);
        }
    }

    /// <inheritdoc />
    public override void Write(
        Utf8JsonWriter writer,
        JsonWebKey value,
        JsonSerializerOptions options
    ) => value.WriteTo(writer);
}
