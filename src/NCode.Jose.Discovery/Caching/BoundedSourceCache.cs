// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.Discovery.Caching;

/// <summary>
/// Keeps the sources a resolver makes on first use, one per key, within a limit: when a new source would pass it, the
/// sources whose copy can no longer answer go first, then the one whose copy stops answering soonest. The status list
/// token resolver and the provider metadata source resolver share it.
/// </summary>
/// <typeparam name="TKey">The type of the key that names a source.</typeparam>
/// <typeparam name="TSource">The type of a source.</typeparam>
/// <param name="readStaleUntil">
/// Reads the time until which a source's copy can answer, or <see langword="null"/> when it holds no copy.
/// </param>
/// <param name="timeProvider">The clock that decides whether a source's copy can still answer.</param>
// See ADR-1676 decision 7 and ADR-1727 decision 5.
internal sealed class BoundedSourceCache<TKey, TSource>(
    Func<TSource, DateTimeOffset?> readStaleUntil,
    TimeProvider timeProvider
)
    where TKey : notnull
{
    /// <summary>
    /// Gets the reader of the time until which a source's copy can answer.
    /// </summary>
    private Func<TSource, DateTimeOffset?> ReadStaleUntil { get; } = readStaleUntil;

    /// <summary>
    /// Gets the clock that decides whether a source's copy can still answer.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the lock that guards <see cref="Sources"/>.
    /// </summary>
    private Lock Gate { get; } = new();

    /// <summary>
    /// Gets the source of each key that was asked for and is still kept.
    /// </summary>
    private Dictionary<TKey, TSource> Sources { get; } = [];

    /// <summary>
    /// Gets the source of a key, or makes it when none is kept and then makes room for it within the limit. The
    /// source is made before any kept one is dropped, so a key that <paramref name="create"/> refuses drops none.
    /// </summary>
    /// <param name="key">The key that names the source.</param>
    /// <param name="limit">The most sources that may be kept, at least 1.</param>
    /// <param name="create">Makes the source of a key that has none, or throws for a key it refuses.</param>
    /// <returns>The source of the key.</returns>
    public TSource GetOrAdd(TKey key, int limit, Func<TKey, TSource> create)
    {
        lock (Gate)
        {
            if (Sources.TryGetValue(key, out var existing))
            {
                return existing;
            }

            var created = create(key);
            MakeRoom(limit);
            Sources[key] = created;
            return created;
        }
    }

    /// <summary>
    /// Removes the sources that hold no usable copy, then the sources whose copy stops being usable soonest, until
    /// fewer than the limit remain. The caller holds <see cref="Gate"/>.
    /// </summary>
    /// <param name="limit">The number of sources that may be kept once a new one is added.</param>
    private void MakeRoom(int limit)
    {
        if (Sources.Count < limit)
        {
            return;
        }

        var now = TimeProvider.GetUtcNow();
        var unusable = new List<TKey>();
        foreach (var entry in Sources)
        {
            var staleUntil = ReadStaleUntil(entry.Value);
            if (staleUntil is null || staleUntil <= now)
            {
                unusable.Add(entry.Key);
            }
        }

        foreach (var key in unusable)
        {
            Sources.Remove(key);
        }

        while (Sources.Count >= limit && Sources.Count > 0)
        {
            var soonest = Sources.MinBy(entry => ReadStaleUntil(entry.Value));
            Sources.Remove(soonest.Key);
        }
    }
}
