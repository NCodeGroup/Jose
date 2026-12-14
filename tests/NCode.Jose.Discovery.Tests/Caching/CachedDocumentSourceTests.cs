// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Discovery.Caching;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Tests.Caching;

/// <summary>
/// Provides unit tests for the <see cref="CachedDocumentSource{TContent, TValue}"/> class, through a source whose
/// fetches the test declares.
/// </summary>
public class CachedDocumentSourceTests
{
    private FakeTimeProvider Time { get; } = new(DiscoveryTestHost.StartTime);
    private TestSource Source { get; }

    public CachedDocumentSourceTests()
    {
        Source = new TestSource(Time);
    }

    private static FetchedContent<int> Answer(int content) =>
        new(false, content, TimeSpan.FromHours(1), $"\"v{content}\"");

    private static DiscoveryException Failure(string failureCode) =>
        new("The document could not be fetched.") { FailureCode = failureCode };

    #region GetValueAsync Tests

    [Fact]
    public async Task GetValueAsync_WhenTheCopyIsFresh_AnswersFromItWithOneFetch()
    {
        Source.Answers.Enqueue(() => Answer(1));

        await Source.GetAsync(keyId: null, CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(59));
        var value = await Source.GetAsync(keyId: null, CancellationToken.None);

        Assert.Equal("value-1", value);
        Assert.Single(Source.ETags);
    }

    [Fact]
    public async Task GetValueAsync_WhenTheServerConfirmsTheCopy_KeepsItsValue()
    {
        Source.Answers.Enqueue(() => Answer(1));
        Source.Answers.Enqueue(() => new(true, 0, TimeSpan.FromHours(1), "\"v1\""));

        await Source.GetAsync(keyId: null, CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var value = await Source.GetAsync(keyId: null, CancellationToken.None);

        Assert.Equal("value-1", value);
        Assert.Equal([null, "\"v1\""], Source.ETags);
    }

    [Fact]
    public async Task GetValueAsync_WhenTheCopyLacksTheKeyIdAfterTheCooldown_FetchesAgain()
    {
        Source.Answers.Enqueue(() => Answer(1));
        Source.Answers.Enqueue(() => Answer(2));

        await Source.GetAsync("value-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(30));
        var value = await Source.GetAsync("value-2", CancellationToken.None);

        Assert.Equal("value-2", value);
        Assert.Equal(2, Source.ETags.Count);
    }

    [Fact]
    public async Task GetValueAsync_WhenARefreshFailsWithinTheStaleWindow_AnswersWithTheLastGoodCopy()
    {
        Source.Answers.Enqueue(() => Answer(1));
        Source.Answers.Enqueue(() => throw Failure(DiscoveryFailureCodes.FetchFailed));

        await Source.GetAsync(keyId: null, CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(119));
        var value = await Source.GetAsync(keyId: null, CancellationToken.None);

        Assert.Equal("value-1", value);
        Assert.Equal(["stale https://issuer.example/document fetch_failed"], Source.Logged);
    }

    [Fact]
    public async Task GetValueAsync_WhenARefreshIsRefusedForAPrivateKey_ThrowsWithoutTheDroppedCopy()
    {
        Source.Answers.Enqueue(() => Answer(1));
        Source.Answers.Enqueue(() => throw Failure(DiscoveryFailureCodes.PrivateKeyRefused));

        await Source.GetAsync(keyId: null, CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Source.GetAsync(keyId: null, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
        Assert.Null(Source.StaleUntil);
    }

    #endregion

    #region StaleUntil Property Tests

    [Fact]
    public async Task StaleUntil_WhenACopyIsCached_IsItsLifetimePlusTheStaleLifetime()
    {
        Source.Answers.Enqueue(() => Answer(1));

        await Source.GetAsync(keyId: null, CancellationToken.None);

        Assert.Equal(DiscoveryTestHost.StartTime.AddHours(2), Source.StaleUntil);
    }

    #endregion

    /// <summary>
    /// A source of a document whose body is a number, whose answer is <c>value-</c> and the number, and whose fetches
    /// the test declares in order.
    /// </summary>
    private sealed class TestSource(TimeProvider timeProvider)
        : CachedDocumentSource<int, string>(
            DiscoveryMetrics.KeySetDocument,
            timeProvider,
            new DiscoveryMetrics(meterFactory: null)
        )
    {
        private static Uri Address { get; } = new("https://issuer.example/document?secret=1");

        public Queue<Func<FetchedContent<int>>> Answers { get; } = [];

        public List<string?> ETags { get; } = [];

        public List<string> Logged { get; } = [];

        protected override TimeSpan RefreshCooldown => TimeSpan.FromSeconds(30);

        protected override TimeSpan StaleLifetime => TimeSpan.FromHours(1);

        public ValueTask<string> GetAsync(string? keyId, CancellationToken cancellationToken) =>
            GetValueAsync(Address, keyId, cancellationToken);

        protected override ValueTask<FetchedContent<int>> FetchAsync(
            Uri address,
            string? etag,
            CancellationToken cancellationToken
        )
        {
            ETags.Add(etag);
            var answer = Answers.Dequeue();
            return ValueTask.FromResult(answer());
        }

        protected override string Read(int content, Uri address) => $"value-{content}";

        protected override bool LacksKey(string value, string keyId) =>
            !string.Equals(value, keyId, StringComparison.Ordinal);

        protected override void LogStaleServed(
            string address,
            string failureCode,
            DateTimeOffset staleUntil
        ) => Logged.Add($"stale {address} {failureCode}");

        protected override void LogFetchFailed(string address, DiscoveryException failure) =>
            Logged.Add($"failed {address} {failure.FailureCode}");
    }
}
