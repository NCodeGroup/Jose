// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;

namespace NCode.Jose;

/// <summary>
/// Represents a JOSE object, a JWS or a JWE, parsed from the compact serialization.
/// </summary>
/// <param name="protectionType">Contains a value indicating how the token is protected, either <c>JWS</c> or
/// <c>JWE</c>.</param>
/// <param name="header">Contains the deserialized JOSE Protected Header from the token.</param>
/// <param name="encodedToken">Contains the original encoded compact token value.</param>
/// <param name="segments">Contains the dot-separated segments of the compact token, as slices over
/// <paramref name="encodedToken"/> (no copies are made).</param>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public sealed class CompactJoseToken(
    string protectionType,
    JsonElement header,
    string encodedToken,
    IReadOnlyList<ReadOnlyMemory<char>> segments
) : JoseToken
{
    /// <inheritdoc />
    public override string ProtectionType { get; } = protectionType;

    /// <inheritdoc />
    public override JoseSerializationFormat SerializationFormat => JoseSerializationFormat.Compact;

    /// <summary>
    /// Gets the dot-separated segments of the compact token, as slices over the original encoded token. A JWS token has
    /// three segments and a JWE token has five.
    /// </summary>
    public IReadOnlyList<ReadOnlyMemory<char>> Segments { get; } = segments;

    /// <inheritdoc />
    public override JsonElement Header { get; } = header;

    /// <inheritdoc />
    public override string ToString() => encodedToken;
}
