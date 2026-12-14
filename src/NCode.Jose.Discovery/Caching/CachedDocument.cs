// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Caching;

/// <summary>
/// Holds the answer read from one fetched document with the times that bound how long it answers and the entity tag of
/// the document.
/// </summary>
/// <typeparam name="TValue">The type of the answer: the keys of a key set, the metadata of a provider or the bytes of a
/// status list token.</typeparam>
/// <param name="Value">The answer the document yielded.</param>
/// <param name="ExpiresAt">The instant the copy stops being fresh.</param>
/// <param name="StaleUntil">The instant after which the copy answers no more, even when a refresh fails.</param>
/// <param name="ETag">The entity tag of the document, or <see langword="null"/> when the server sent none.</param>
// See ADR-1679 decision 2.
internal sealed record CachedDocument<TValue>(
    TValue Value,
    DateTimeOffset ExpiresAt,
    DateTimeOffset StaleUntil,
    string? ETag
);
