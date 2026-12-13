// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jose.Replay;

/// <summary>
/// Provides the in-memory <see cref="IReplayCache"/> that <c>AddJoseLibrary</c> registers, which serves one instance
/// and holds at most <see cref="MemoryReplayCacheOptions.MaxEntries"/> entries, never evicting an unexpired one.
/// </summary>
/// <param name="timeProvider">The <see cref="System.TimeProvider"/> that gives the current time.</param>
/// <param name="options">The options that bound the number of entries.</param>
// See ADR-1628 decisions 4 and 5.
internal class MemoryReplayCache(
    TimeProvider timeProvider,
    IOptions<MemoryReplayCacheOptions> options
) : IReplayCache
{
    private TimeProvider TimeProvider { get; } = timeProvider;
    private int MaxEntries { get; } = options.Value.MaxEntries;
    private Lock Gate { get; } = new();
    private Dictionary<string, DateTimeOffset> Entries { get; } = new(StringComparer.Ordinal);

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">The cache holds <see cref="MemoryReplayCacheOptions.MaxEntries"/>
    /// unexpired entries, none of them <paramref name="key"/>.</exception>
    public ValueTask<bool> TryAddAsync(
        string key,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        cancellationToken.ThrowIfCancellationRequested();

        var now = TimeProvider.GetUtcNow();
        lock (Gate)
        {
            var isHeld = Entries.TryGetValue(key, out var heldUntil);
            if (isHeld && heldUntil >= now)
                return ValueTask.FromResult(false);

            if (!isHeld && Entries.Count >= MaxEntries)
            {
                RemoveExpired(now);
                if (Entries.Count >= MaxEntries)
                    throw new InvalidOperationException(
                        $"The replay cache holds its maximum of {MaxEntries} unexpired entries."
                    );
            }

            Entries[key] = expiresAt;
        }

        return ValueTask.FromResult(true);
    }

    /// <summary>
    /// Removes every entry whose expiry is before <paramref name="now"/>. The caller holds <see cref="Gate"/>.
    /// </summary>
    /// <param name="now">The current time.</param>
    private void RemoveExpired(DateTimeOffset now)
    {
        foreach (var (key, heldUntil) in Entries)
        {
            if (heldUntil < now)
                Entries.Remove(key);
        }
    }
}
