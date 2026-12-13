// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Tests;

/// <summary>
/// A payload type of a caller's own, which the default options of the JOSE serializer don't resolve (ADR-1641).
/// </summary>
/// <param name="Sub">The subject the payload names.</param>
public sealed record TestPayload(string Sub);
