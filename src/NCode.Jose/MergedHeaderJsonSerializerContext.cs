// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace NCode.Jose;

/// <summary>
/// The source-generated JSON metadata of the header that the JSON serialization merges from a JWS signature's or a
/// JWE recipient's headers, so a trimmed or native AOT application writes it without reflection.
/// </summary>
// See ADR-1647.
[JsonSerializable(typeof(JsonObject))]
internal sealed partial class MergedHeaderJsonSerializerContext : JsonSerializerContext;
