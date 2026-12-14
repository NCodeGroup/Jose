// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Caching;
using NCode.Jose.Discovery.Logging;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.StatusLists;

/// <summary>
/// Provides the bytes of one remote status list token, of one media type, from a cached copy. The source keeps the
/// copy for the token's <c>ttl</c>, never past its <c>exp</c>, shares one fetch among the callers that wait for it,
/// remembers a failure for the refresh cooldown, and lets a stale copy answer only when the options allow it.
/// </summary>
/// <param name="address">The address of the status list token.</param>
/// <param name="mediaType">The media type to ask for, which the answer must have.</param>
/// <param name="fetcher">The fetcher that gets and checks the token.</param>
/// <param name="options">The options that bound the fetch and the copy.</param>
/// <param name="timeProvider">The clock that decides when the copy expires.</param>
/// <param name="logger">The logger of the source.</param>
/// <param name="metrics">The metrics that count each lookup and record each fetch's duration and span.</param>
// See ADR-1676 decisions 2 to 6 and 8.
internal class StatusListTokenSource(
    Uri address,
    string mediaType,
    DocumentFetcher fetcher,
    IOptions<StatusListTokenResolverOptions> options,
    TimeProvider timeProvider,
    ILogger<StatusListTokenSource> logger,
    DiscoveryMetrics metrics
)
{
    /// <summary>
    /// Gets the address of the status list token.
    /// </summary>
    private Uri Address { get; } = address;

    /// <summary>
    /// Gets the media type to ask for, which the answer must have.
    /// </summary>
    private string MediaType { get; } = mediaType;

    /// <summary>
    /// Gets the media types a fetch accepts: the one the source asks for.
    /// </summary>
    private string[] MediaTypes { get; } = [mediaType];

    /// <summary>
    /// Gets the fetcher that gets and checks the token.
    /// </summary>
    private DocumentFetcher Fetcher { get; } = fetcher;

    /// <summary>
    /// Gets the options that bound the fetch and the copy.
    /// </summary>
    private IOptions<StatusListTokenResolverOptions> OptionsAccessor { get; } = options;

    /// <summary>
    /// Gets the clock that decides when the copy expires.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the logger of the source.
    /// </summary>
    private ILogger<StatusListTokenSource> Logger { get; } = logger;

    /// <summary>
    /// Gets the metrics that count each lookup and record each fetch's duration and span.
    /// </summary>
    private DiscoveryMetrics Metrics { get; } = metrics;

    /// <summary>
    /// Gets the lock that guards the cached copy, the last failure and the shared fetch.
    /// </summary>
    private Lock Gate { get; } = new();

    // The members below are guarded by Gate.

    /// <summary>
    /// Gets or sets the cached copy of the token, or <see langword="null"/> before the first successful fetch.
    /// </summary>
    private CachedStatusListToken? Current { get; set; }

    /// <summary>
    /// Gets or sets the failure of the last fetch, or <see langword="null"/> when that fetch succeeded.
    /// </summary>
    private DiscoveryException? LastFailure { get; set; }

    /// <summary>
    /// Gets or sets the time the last fetch ended, which starts the refresh cooldown.
    /// </summary>
    private DateTimeOffset? LastFetchEnd { get; set; }

    /// <summary>
    /// Gets or sets the fetch in flight that the waiting callers share, or <see langword="null"/> when none is.
    /// </summary>
    private Lazy<Task<LookupAnswer<ReadOnlyMemory<byte>>>>? Fetch { get; set; }

    /// <summary>
    /// Gets the instant after which the cached copy answers no more, or <see langword="null"/> when there is none.
    /// </summary>
    public virtual DateTimeOffset? StaleUntil
    {
        get
        {
            lock (Gate)
            {
                return Current?.StaleUntil;
            }
        }
    }

    // Each answer is counted by how the cache gave it; a lookup its caller's token cancels is not counted, since no
    // document failed to answer it (ADR-1637 decision 7).
    /// <summary>
    /// Gets the bytes of the status list token: the cached copy while it is fresh, otherwise the result of one shared
    /// fetch.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The bytes of the token as received, never empty.</returns>
    /// <exception cref="DiscoveryException">The token could not be fetched and no copy may answer.</exception>
    public virtual async ValueTask<ReadOnlyMemory<byte>> GetTokenAsync(
        CancellationToken cancellationToken
    )
    {
        var settings = OptionsAccessor.Value;
        Lazy<Task<LookupAnswer<ReadOnlyMemory<byte>>>> fetch;
        lock (Gate)
        {
            var now = TimeProvider.GetUtcNow();
            var coolingDown = LastFetchEnd is { } end && now - end < settings.RefreshCooldown;
            var current = Current;

            if (current is not null && now < current.ExpiresAt)
            {
                Metrics.RecordLookup(DiscoveryMetrics.StatusListDocument, DiscoveryMetrics.Hit);
                return current.Content;
            }

            if (coolingDown && Fetch is null)
            {
                if (LastFailure is { } failure)
                {
                    if (current is not null && now < current.StaleUntil)
                    {
                        Metrics.RecordLookup(
                            DiscoveryMetrics.StatusListDocument,
                            DiscoveryMetrics.Stale
                        );
                        return current.Content;
                    }

                    Metrics.RecordLookup(
                        DiscoveryMetrics.StatusListDocument,
                        DiscoveryMetrics.Failure
                    );
                    throw new DiscoveryException(failure.Message, failure)
                    {
                        FailureCode = failure.FailureCode,
                    };
                }

                // A copy past its exp answers for the rest of the cooldown, and is fetched again after it.
                if (current is not null)
                {
                    Metrics.RecordLookup(
                        DiscoveryMetrics.StatusListDocument,
                        DiscoveryMetrics.Stale
                    );
                    return current.Content;
                }
            }

            fetch = Fetch ??= new Lazy<Task<LookupAnswer<ReadOnlyMemory<byte>>>>(() =>
                FetchAndStoreAsync(CancellationToken.None).AsTask()
            );
        }

        var task = fetch.Value;
        LookupAnswer<ReadOnlyMemory<byte>> answer;
        try
        {
            answer = await task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            Metrics.RecordLookup(DiscoveryMetrics.StatusListDocument, DiscoveryMetrics.Failure);
            throw;
        }

        Metrics.RecordLookup(DiscoveryMetrics.StatusListDocument, answer.CacheResult);
        return answer.Value;
    }

    /// <summary>
    /// Fetches the token, stores the copy it yields and returns its bytes, or answers a failed fetch, and records the
    /// fetch's duration and span. The fetch is shared by every waiting caller, so its token is never a caller's: one
    /// caller's cancellation cannot cancel it.
    /// </summary>
    /// <param name="cancellationToken">The token of the shared fetch, which no caller holds.</param>
    /// <returns>The bytes of the fetched copy, or of the last good copy that answers for a failed fetch, with the cache
    /// result each waiting lookup counts.</returns>
    // The span starts inside this asynchronous method, so the caller's current activity is the same before and after
    // the call (ADR-1637 decision 6). One check, and no span or clock when nothing listens (ADR-1639).
    private async ValueTask<LookupAnswer<ReadOnlyMemory<byte>>> FetchAndStoreAsync(
        CancellationToken cancellationToken
    )
    {
        var measurement = Metrics.IsFetchEnabled
            ? Metrics.StartFetch(DiscoveryMetrics.StatusListDocument)
            : default;
        try
        {
            var settings = OptionsAccessor.Value;
            CachedStatusListToken? held;
            lock (Gate)
            {
                held = Current;
            }

            var request = new DocumentRequest(Address, false, MediaTypes, held?.ETag)
            {
                ClientName = DiscoveryHttpClientNames.StatusList,
                MaxRedirects = settings.MaxRedirects,
                MaxResponseSizeBytes = settings.MaxResponseSizeBytes,
            };
            var fetched = await Fetcher
                .FetchContentAsync(request, cancellationToken)
                .ConfigureAwait(false);

            var now = TimeProvider.GetUtcNow();
            ReadOnlyMemory<byte> content;
            if (fetched.NotModified && held is not null)
            {
                content = held.Content;
            }
            else
            {
                content = fetched.Content;
                if (content.IsEmpty)
                {
                    var redacted = DiscoveryAddress.Redact(Address);
                    throw new DiscoveryException($"The status list token at {redacted} is empty.")
                    {
                        FailureCode = DiscoveryFailureCodes.DocumentInvalid,
                    };
                }
            }

            var next = CachedStatusListToken.Create(
                content,
                MediaType,
                fetched.ETag,
                fetched.Lifetime,
                now,
                settings
            );
            lock (Gate)
            {
                Current = next;
                LastFailure = null;
                LastFetchEnd = now;
            }

            measurement.RecordSuccess();
            var cacheResult = held is null ? DiscoveryMetrics.Miss : DiscoveryMetrics.Refresh;
            return new LookupAnswer<ReadOnlyMemory<byte>>(next.Content, cacheResult);
        }
        catch (Exception exception)
        {
            measurement.RecordFailure(exception);
            if (
                exception is DiscoveryException failure
                && TryAnswerFailedFetch(failure, out var stale)
            )
            {
                return new LookupAnswer<ReadOnlyMemory<byte>>(stale, DiscoveryMetrics.Stale);
            }

            throw;
        }
        finally
        {
            lock (Gate)
            {
                Fetch = null;
            }
        }
    }

    /// <summary>
    /// Records a failed fetch, then finds the last good copy while it may still answer, and logs the outcome. Nothing
    /// drops the copy: a failure never shows a reason to.
    /// </summary>
    /// <param name="exception">The failure of the fetch.</param>
    /// <param name="content">The bytes of the last good copy, when this method returns <see langword="true"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the last good copy answers; <see langword="false"/> when the failure is thrown.
    /// </returns>
    private bool TryAnswerFailedFetch(
        DiscoveryException exception,
        out ReadOnlyMemory<byte> content
    )
    {
        CachedStatusListToken? held;
        DateTimeOffset now;
        lock (Gate)
        {
            now = TimeProvider.GetUtcNow();
            LastFailure = exception;
            LastFetchEnd = now;
            held = Current;
        }

        var redacted = DiscoveryAddress.Redact(Address);
        if (held is not null && now < held.StaleUntil)
        {
            Logger.StaleStatusListServed(redacted, exception.FailureCode, held.StaleUntil);
            content = held.Content;
            return true;
        }

        Logger.StatusListFetchFailed(redacted, exception.FailureCode, exception);
        content = default;
        return false;
    }
}
