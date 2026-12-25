// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose.Json;

namespace NCode.Jose;

/// <summary>
/// Contains options for Jose services and algorithms.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public sealed class JoseSerializerOptions
{
    /// <summary>
    /// Gets or sets a list containing the names of all the disabled algorithms.
    /// </summary>
    public List<string> DisabledAlgorithms { get; set; } = [];

    /// <summary>
    /// Gets or sets the largest payload, in bytes, that decrypting a compressed JWE may produce; a JWE whose payload
    /// decompresses to more is refused with a <see cref="JoseDecompressionException"/>. The default value is
    /// 1 048 576.
    /// </summary>
    public int MaxDecompressedSizeBytes { get; set; } = 1_048_576;

    /// <summary>
    /// Gets or sets the largest number of signatures that a JWS in the JSON serialization may carry; a JWS with more
    /// is refused with a <see cref="JoseException"/> before any key is used, and the serializer writes
    /// none with more. The default value is 16.
    /// </summary>
    // See ADR-1694.
    public int MaxSignatures { get; set; } = 16;

    /// <summary>
    /// Gets or sets the largest number of recipients that a JWE in the JSON serialization may carry; a JWE with more
    /// is refused with a <see cref="JoseException"/> before any key is used, and the serializer writes
    /// none with more. The default value is 16.
    /// </summary>
    // See ADR-1694.
    public int MaxRecipients { get; set; } = 16;

    /// <summary>
    /// Gets the <see cref="JsonSerializerOptions"/> that is used for JSON serialization. Its type information comes from
    /// the source-generated metadata of the JSON types a JOSE header or payload holds, never from reflection: add a
    /// resolver for a payload or claim value of another type to its <c>TypeInfoResolverChain</c>.
    /// </summary>
    // See ADR-1647.
    public JsonSerializerOptions JsonSerializerOptions { get; } =
        new(JsonSerializerDefaults.Web)
        {
            Converters = { ObjectJsonConverter.Default },
            TypeInfoResolverChain = { JoseJsonSerializerContext.Default },
        };
}
