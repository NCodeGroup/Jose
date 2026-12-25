// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.Algorithms;

/// <summary>
/// Provides a delegate to perform the calculation of a cryptographic hash function.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public delegate bool HashFunction(
    ReadOnlySpan<byte> source,
    Span<byte> destination,
    out int bytesWritten
);
