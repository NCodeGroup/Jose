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

    [Fact]
    public async Task TryAddAsync_WhenTheKeysDifferOnlyInCase_ReturnsTrue()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        Assert.True(await cache.TryAddAsync("jwt:abc", expiresAt, CancellationToken.None));

        var added = await cache.TryAddAsync("jwt:ABC", expiresAt, CancellationToken.None);

        Assert.True(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenTheCacheIsFullOfUnexpiredEntries_ThrowsInvalidOperationException()
    {
        var cache = CreateCache(maxEntries: 1);
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        Assert.True(await cache.TryAddAsync("jwt:first", expiresAt, CancellationToken.None));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await cache.TryAddAsync("jwt:second", expiresAt, CancellationToken.None)
        );
    }

    [Fact]
    public async Task TryAddAsync_WhenTheCacheIsFullOfUnexpiredEntries_KeepsTheHeldEntry()
    {
        var cache = CreateCache(maxEntries: 1);
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        Assert.True(await cache.TryAddAsync("jwt:first", expiresAt, CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await cache.TryAddAsync("jwt:second", expiresAt, CancellationToken.None)
        );
        TimeProvider.Advance(TimeSpan.FromMinutes(1));

        var added = await cache.TryAddAsync("jwt:first", expiresAt, CancellationToken.None);

        Assert.False(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenTheCacheIsFullAndAnEntryHasExpired_RemovesItAndAddsTheKey()
    {
        var cache = CreateCache(maxEntries: 1);
        var now = TimeProvider.GetUtcNow();
        Assert.True(
            await cache.TryAddAsync("jwt:first", now.AddMinutes(1), CancellationToken.None)
        );
        TimeProvider.Advance(TimeSpan.FromMinutes(2));

        var added = await cache.TryAddAsync(
            "jwt:second",
            now.AddMinutes(5),
            CancellationToken.None
        );

        Assert.True(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenAnEarlierExpiryIsAddedLater_RemovesItOnceExpired()
    {
        var cache = CreateCache(maxEntries: 2);
        var now = TimeProvider.GetUtcNow();
        Assert.True(
            await cache.TryAddAsync("jwt:first", now.AddMinutes(5), CancellationToken.None)
        );
        Assert.True(
            await cache.TryAddAsync("jwt:second", now.AddMinutes(1), CancellationToken.None)
        );
        TimeProvider.Advance(TimeSpan.FromMinutes(2));

        var added = await cache.TryAddAsync(
            "jwt:third",
            now.AddMinutes(10),
            CancellationToken.None
        );

        Assert.True(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenAFullCacheRefusedAKey_AddsItOnceTheEarliestEntryExpires()
    {
        var cache = CreateCache(maxEntries: 2);
        var now = TimeProvider.GetUtcNow();
        Assert.True(
            await cache.TryAddAsync("jwt:first", now.AddMinutes(1), CancellationToken.None)
        );
        Assert.True(
            await cache.TryAddAsync("jwt:second", now.AddMinutes(3), CancellationToken.None)
        );
        TimeProvider.Advance(TimeSpan.FromMinutes(2));
        Assert.True(
            await cache.TryAddAsync("jwt:third", now.AddMinutes(10), CancellationToken.None)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await cache.TryAddAsync("jwt:fourth", now.AddMinutes(10), CancellationToken.None)
        );
        TimeProvider.Advance(TimeSpan.FromMinutes(2));

        var added = await cache.TryAddAsync(
            "jwt:fourth",
            now.AddMinutes(10),
            CancellationToken.None
        );

        Assert.True(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenOneKeyIsAddedConcurrently_ReturnsTrueOnce()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var adds = Enumerable
            .Range(0, 1000)
            .Select(_ =>
                Task.Run(async () =>
                {
                    await gate.Task;
                    return await cache.TryAddAsync(Key, expiresAt, CancellationToken.None);
                })
            )
            .ToArray();
        Assert.DoesNotContain(adds, add => add.IsCompleted);

        gate.SetResult();
        var results = await Task.WhenAll(adds);

        Assert.Single(results, added => added);
    }

    [Fact]
    public async Task TryAddAsync_WhenTheCallerHasCancelled_ThrowsOperationCanceledException()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        using var cancellationSource = new CancellationTokenSource();
        await cancellationSource.CancelAsync();

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await cache.TryAddAsync(Key, expiresAt, cancellationSource.Token)
        );
    }

    [Fact]
    public async Task TryAddAsync_WhenTheKeyIsEmpty_ThrowsArgumentException()
    {
        var cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await cache.TryAddAsync(string.Empty, expiresAt, CancellationToken.None)
        );
    }

    #endregion

    #region Partitioned TryAddAsync Tests

    [Fact]
    public async Task TryAddAsync_WhenTwoPartitionsAddOneKey_ReturnsTrueForEach()
    {
        IReplayCache cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);

        var first = await cache.TryAddAsync("tenant-a", Key, expiresAt, CancellationToken.None);
        var second = await cache.TryAddAsync("tenant-b", Key, expiresAt, CancellationToken.None);

        Assert.True(first);
        Assert.True(second);
    }

    [Fact]
    public async Task TryAddAsync_WhenOnePartitionAddsAKeyTwice_ReturnsFalseTheSecondTime()
    {
        IReplayCache cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        await cache.TryAddAsync("tenant-a", Key, expiresAt, CancellationToken.None);

        var added = await cache.TryAddAsync("tenant-a", Key, expiresAt, CancellationToken.None);

        Assert.False(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenThePartitionIsEmpty_SharesTheUnpartitionedEntries()
    {
        IReplayCache cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        await cache.TryAddAsync(Key, expiresAt, CancellationToken.None);

        var added = await cache.TryAddAsync(string.Empty, Key, expiresAt, CancellationToken.None);

        Assert.False(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenAPartitionEndsWithTheKeysPrefix_KeepsThePartitionsApart()
    {
        IReplayCache cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        await cache.TryAddAsync("a:b", "c", expiresAt, CancellationToken.None);

        var added = await cache.TryAddAsync("a", "b:c", expiresAt, CancellationToken.None);

        Assert.True(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenAPartitionIsNamed_AddsTheComposedKeyToTheUnpartitionedCache()
    {
        IReplayCache cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);
        await cache.TryAddAsync("a:b", "c", expiresAt, CancellationToken.None);

        var added = await cache.TryAddAsync("partition:YTpi:c", expiresAt, CancellationToken.None);

        Assert.False(added);
    }

    [Fact]
    public async Task TryAddAsync_WhenThePartitionIsNull_ThrowsArgumentNullException()
    {
        IReplayCache cache = CreateCache();
        var expiresAt = TimeProvider.GetUtcNow().AddMinutes(5);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await cache.TryAddAsync(null!, Key, expiresAt, CancellationToken.None)
        );

        Assert.Equal("partition", exception.ParamName);
    }

    #endregion
}
