// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Caching;

/// <summary>
/// Holds what a source's shared fetch answered, with the cache result that each lookup waiting on the fetch counts.
/// </summary>
/// <typeparam name="T">The type of the answer: the keys of a key set or the metadata of a provider.</typeparam>
/// <param name="Value">The answer.</param>
/// <param name="CacheResult">The cache result each waiting lookup counts: <c>miss</c>, <c>refresh</c> or
/// <c>stale</c>.</param>
// See ADR-1637 decision 7.
internal readonly record struct LookupAnswer<T>(T Value, string CacheResult);
