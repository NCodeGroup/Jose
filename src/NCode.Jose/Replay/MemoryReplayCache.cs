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
    /// <summary>
    /// Gets the <see cref="System.TimeProvider"/> that gives the current time.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the most entries the cache holds.
    /// </summary>
    private int MaxEntries { get; } = options.Value.MaxEntries;

    /// <summary>
    /// Gets the lock that guards <see cref="Entries"/> and <see cref="EarliestExpiry"/>.
    /// </summary>
    private Lock Gate { get; } = new();

    /// <summary>
    /// Gets the entries, each key with the last instant it is held, keys compared ordinally. Read and written only under
    /// <see cref="Gate"/>.
    /// </summary>
    private Dictionary<string, DateTimeOffset> Entries { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets or sets an instant no later than the earliest expiry among <see cref="Entries"/>, or
    /// <see cref="DateTimeOffset.MaxValue"/> when there are none, so a full cache skips the scan for expired entries
    /// while none can have expired. Read and written only under <see cref="Gate"/>.
    /// </summary>
    private DateTimeOffset EarliestExpiry { get; set; } = DateTimeOffset.MaxValue;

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
                // No entry expires before EarliestExpiry, so until then a scan would remove nothing.
                if (EarliestExpiry < now)
                    RemoveExpired(now);

                if (Entries.Count >= MaxEntries)
                    throw new InvalidOperationException(
                        $"The replay cache holds its maximum of {MaxEntries} unexpired entries."
                    );
            }

            Entries[key] = expiresAt;
            if (expiresAt < EarliestExpiry)
                EarliestExpiry = expiresAt;
        }

        return ValueTask.FromResult(true);
    }

    /// <summary>
    /// Removes every entry whose expiry is before <paramref name="now"/>, and sets <see cref="EarliestExpiry"/> to the
    /// earliest expiry among the entries left. The caller holds <see cref="Gate"/>.
    /// </summary>
    /// <param name="now">The current time.</param>
    private void RemoveExpired(DateTimeOffset now)
    {
        var earliestExpiry = DateTimeOffset.MaxValue;
        foreach (var (key, heldUntil) in Entries)
        {
            if (heldUntil < now)
                Entries.Remove(key);
            else if (heldUntil < earliestExpiry)
                earliestExpiry = heldUntil;
        }

        EarliestExpiry = earliestExpiry;
    }
}
