// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Algorithms;

/// <summary>
/// Provides a delegate to perform the calculation of a <c>keyed hash (HMAC)</c> function.
/// </summary>
internal delegate bool KeyedHashFunction(
    ReadOnlySpan<byte> key,
    ReadOnlySpan<byte> source,
    Span<byte> destination,
    out int bytesWritten
);
