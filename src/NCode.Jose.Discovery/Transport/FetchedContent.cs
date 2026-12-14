// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Holds the answer of one fetch of a remote document, with its body as received.
/// </summary>
/// <param name="NotModified">
/// <see langword="true"/> when the server confirmed the copy the caller holds, so <paramref name="Content"/> is empty.
/// </param>
/// <param name="Content">The body as received, unless <paramref name="NotModified"/>.</param>
/// <param name="Lifetime">How long the document stays fresh, held between the minimum and the maximum lifetime.</param>
/// <param name="ETag">The entity tag of the document, or <see langword="null"/> when the server sent none.</param>
internal readonly record struct FetchedContent(
    bool NotModified,
    ReadOnlyMemory<byte> Content,
    TimeSpan Lifetime,
    string? ETag
);
