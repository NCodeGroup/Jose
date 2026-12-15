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
    /// <summary>
    /// Creates the answer of a fetch of a document whose body is the number, fresh for one hour and tagged with the
    /// number.
    /// </summary>
    /// <param name="content">The number the body holds.</param>
    /// <returns>The answer of the fetch.</returns>
    private static FetchedContent<int> Answer(int content) =>
        new(false, content, TimeSpan.FromHours(1), $"\"v{content}\"");

    /// <summary>
    /// Creates the failure of a fetch.
    /// </summary>
    /// <param name="failureCode">The code of the failure.</param>
    /// <returns>The failure.</returns>
    private static DiscoveryException Failure(string failureCode) =>
        new("The document could not be fetched.") { FailureCode = failureCode };

    /// <summary>
    /// Gets the clock of the source.
    /// </summary>
    private FakeTimeProvider Time { get; } = new(DiscoveryTestHost.StartTime);

    /// <summary>
    /// Gets the source under test.
    /// </summary>
    private TestSource Source { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="CachedDocumentSourceTests"/> class over a new source.
    /// </summary>
    public CachedDocumentSourceTests()
    {
        Source = new TestSource(Time);
    }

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

    [Fact]
    public async Task GetValueAsync_WhenTheFirstFetchFailedWithinTheCooldown_ThrowsTheRememberedFailure()
    {
        Source.Answers.Enqueue(() => throw Failure(DiscoveryFailureCodes.FetchFailed));

        var first = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Source.GetAsync(keyId: null, CancellationToken.None)
        );
        Time.Advance(TimeSpan.FromSeconds(29));
        var second = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Source.GetAsync(keyId: null, CancellationToken.None)
        );

        Assert.Same(first, second.InnerException);
        Assert.Single(Source.ETags);
    }

    [Fact]
    public async Task GetValueAsync_WhenTheFirstFetchFailedAndTheCooldownHasPassed_FetchesAgain()
    {
        Source.Answers.Enqueue(() => throw Failure(DiscoveryFailureCodes.FetchFailed));
        Source.Answers.Enqueue(() => Answer(1));

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Source.GetAsync(keyId: null, CancellationToken.None)
        );
        Time.Advance(TimeSpan.FromSeconds(30));
        var value = await Source.GetAsync(keyId: null, CancellationToken.None);

        Assert.Equal("value-1", value);
        Assert.Equal(2, Source.ETags.Count);
    }

    [Fact]
    public async Task GetValueAsync_WhenTheCallersTokenIsAlreadyCancelled_ThrowsOperationCanceled()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Source.Held = gate.Task;
        Source.Answers.Enqueue(() => Answer(1));
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await Source.GetAsync(keyId: null, cancellation.Token)
        );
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
        /// <summary>
        /// Gets the address of the document, which holds a query the log messages leave out.
        /// </summary>
        private static Uri Address { get; } = new("https://issuer.example/document?secret=1");

        /// <summary>
        /// Gets the answers of the fetches, in order: each is made when its fetch runs, so it can throw.
        /// </summary>
        public Queue<Func<FetchedContent<int>>> Answers { get; } = [];

        /// <summary>
        /// Gets the entity tag each fetch was sent with.
        /// </summary>
        public List<string?> ETags { get; } = [];

        /// <summary>
        /// Gets the log messages the source asked for.
        /// </summary>
        public List<string> Logged { get; } = [];

        /// <summary>
        /// Gets or sets the task each fetch waits for before it answers: complete, unless a test holds the fetch back.
        /// </summary>
        public Task Held { get; set; } = Task.CompletedTask;

        /// <inheritdoc />
        protected override TimeSpan RefreshCooldown => TimeSpan.FromSeconds(30);

        /// <inheritdoc />
        protected override TimeSpan StaleLifetime => TimeSpan.FromHours(1);

        /// <summary>
        /// Gets the answer for a <c>kid</c>.
        /// </summary>
        /// <param name="keyId">The <c>kid</c> the caller asks for, or <see langword="null"/> when it asks for none.</param>
        /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
        /// <returns>The answer.</returns>
        public ValueTask<string> GetAsync(string? keyId, CancellationToken cancellationToken) =>
            GetValueAsync(Address, keyId, cancellationToken);

        /// <inheritdoc />
        protected override async ValueTask<FetchedContent<int>> FetchAsync(
            Uri address,
            string? etag,
            CancellationToken cancellationToken
        )
        {
            ETags.Add(etag);
            var answer = Answers.Dequeue();
            await Held;
            return answer();
        }

        /// <inheritdoc />
        protected override string Read(int content, Uri address) => $"value-{content}";

        /// <inheritdoc />
        protected override bool LacksKey(string value, string keyId) =>
            !string.Equals(value, keyId, StringComparison.Ordinal);

        /// <inheritdoc />
        protected override void LogStaleServed(
            string address,
            string failureCode,
            DateTimeOffset staleUntil
        ) => Logged.Add($"stale {address} {failureCode}");

        /// <inheritdoc />
        protected override void LogFetchFailed(string address, DiscoveryException failure) =>
            Logged.Add($"failed {address} {failure.FailureCode}");
    }
}
