// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Replay;

namespace NCode.Jose.Tests.Replay;

// See ADR-1628.
public class MemoryReplayCacheTests
{
    private const string Key = "jwt:key-1";

    private FakeTimeProvider TimeProvider { get; } =
        new(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));

    private MemoryReplayCache CreateCache(int maxEntries = 100_000)
    {
        var options = Options.Create(new MemoryReplayCacheOptions { MaxEntries = maxEntries });
        return new MemoryReplayCache(TimeProvider, options);
    }

    #region TryAddAsync Tests

    [Fact]
    public async Task TryAddAsync_WhenTheKeyIsNew_ReturnsTrue()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);

        var added = await cache.TryAddAsync(Key, expiresAt, CancellationToken.None);

        Assert.True(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenAnUnexpiredEntryHoldsTheKey_ReturnsFalse()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        Assert.True(await cache.TryAddAsync(Key, expiresAt, CancellationToken.None));

        var added = await cache.TryAddAsync(Key, expiresAt, CancellationToken.None);

        Assert.False(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenTheEntryExpiresNow_ReturnsFalse()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        Assert.True(await cache.TryAddAsync(Key, expiresAt, CancellationToken.None));
        TimeProvider.Advance(TimeSpan.FromMinutes(5));

        var added = await cache.TryAddAsync(Key, expiresAt, CancellationToken.None);

        Assert.False(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenTheEntryHasExpired_ReturnsTrue()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        Assert.True(await cache.TryAddAsync(Key, expiresAt, CancellationToken.None));
        TimeProvider.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromTicks(1));

        var added = await cache.TryAddAsync(Key, expiresAt.AddMinutes(5), CancellationToken.None);

        Assert.True(added);
    }

    #endregion
}
