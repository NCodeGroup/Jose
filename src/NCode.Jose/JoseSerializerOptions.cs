// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;
using NCode.Jose.Json;

namespace NCode.Jose;

/// <summary>
/// Contains options for Jose services and algorithms.
/// </summary>
[PublicAPI]
public sealed class JoseSerializerOptions
{
    /// <summary>
    /// Gets or sets a list containing the codes of all the disabled algorithms.
    /// </summary>
    public List<string> DisabledAlgorithms { get; set; } = [];

    /// <summary>
    /// Gets or sets the largest payload, in bytes, that decrypting a compressed JWE may produce; a JWE whose payload
    /// decompresses to more is refused with a <see cref="Exceptions.JoseDecompressionException"/>. The default value is
    /// 1 048 576.
    /// </summary>
    public int MaxDecompressedSizeBytes { get; set; } = 1_048_576;

    /// <summary>
    /// Gets the <see cref="JsonSerializerOptions"/> that is used for JSON serialization.
    /// </summary>
    public JsonSerializerOptions JsonSerializerOptions { get; } =
        new(JsonSerializerDefaults.Web) { Converters = { ObjectJsonConverter.Default } };
}
