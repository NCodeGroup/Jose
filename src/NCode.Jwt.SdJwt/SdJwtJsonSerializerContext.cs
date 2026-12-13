// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace NCode.Jwt.SdJwt;

/// <summary>
/// The source-generated JSON metadata of the JSON types NCode.Jwt.SdJwt writes, so a trimmed or native AOT
/// application issues and verifies a Selective Disclosure JWT without reflection.
/// </summary>
// See ADR-1647.
[JsonSerializable(typeof(JsonNode))]
[JsonSerializable(typeof(JsonObject))]
internal sealed partial class SdJwtJsonSerializerContext : JsonSerializerContext;
