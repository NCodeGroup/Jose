// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Serialization;

namespace NCode.Jose.Tests;

/// <summary>
/// The source-generated JSON metadata of <see cref="TestPayload"/>, the resolver a caller adds for a payload type of
/// its own (ADR-1647).
/// </summary>
[JsonSerializable(typeof(TestPayload))]
internal sealed partial class TestPayloadJsonContext : JsonSerializerContext;
