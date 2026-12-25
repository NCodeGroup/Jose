// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;

namespace NCode.Jose;

/// <summary>
/// Represents a JOSE object, a JWS or a JWE, parsed from one of the JSON serializations (flattened or general), as
/// defined by <c>RFC 7515</c> §7.2 (JWS) and <c>RFC 7516</c> §7.2 (JWE).
/// </summary>
/// <param name="protectionType">Contains a value indicating how the token is protected, either <c>JWS</c> or
/// <c>JWE</c>.</param>
/// <param name="serializationFormat">Contains a value indicating the JSON serialization format.</param>
/// <param name="encodedToken">Contains the original encoded token value.</param>
/// <param name="root">Contains the parsed root JSON object of the token.</param>
/// <param name="header">Contains the primary JOSE header of the token.</param>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public sealed class JsonJoseToken(
    string protectionType,
    JoseSerializationFormat serializationFormat,
    string encodedToken,
    JsonElement root,
    JsonElement header
) : JoseToken
{
    /// <inheritdoc />
    public override string ProtectionType { get; } = protectionType;

    /// <inheritdoc />
    public override JoseSerializationFormat SerializationFormat { get; } = serializationFormat;

    /// <summary>
    /// Gets the parsed root JSON object of the token.
    /// </summary>
    public JsonElement Root { get; } = root;

    /// <inheritdoc />
    public override JsonElement Header { get; } = header;

    /// <inheritdoc />
    public override string ToString() => encodedToken;
}
