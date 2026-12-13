// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Holds the answer of one fetch of a remote document.
/// </summary>
/// <param name="NotModified">
/// <see langword="true"/> when the server confirmed the copy the caller holds, so <paramref name="Document"/> is empty.
/// </param>
/// <param name="Document">The parsed document, a JSON object, unless <paramref name="NotModified"/>.</param>
/// <param name="Lifetime">How long the document stays fresh, held between the minimum and the maximum lifetime.</param>
/// <param name="ETag">The entity tag of the document, or <see langword="null"/> when the server sent none.</param>
internal readonly record struct FetchedDocument(
    bool NotModified,
    JsonElement Document,
    TimeSpan Lifetime,
    string? ETag
);
