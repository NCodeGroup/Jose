// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace NCode.Cose;

/// <summary>
/// The source-generated JSON metadata of the JSON types NCode.Cose writes, so a trimmed or native AOT application
/// converts a COSE_Key without reflection.
/// </summary>
// See ADR-1647.
[JsonSerializable(typeof(JsonObject))]
internal sealed partial class CoseJsonSerializerContext : JsonSerializerContext;
