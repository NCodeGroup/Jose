// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;

namespace NCode.Jose.Discovery.Caching;

/// <summary>
/// Provides the answer of one remote document from a cached copy. The source refreshes the copy when it expires, or when
/// a caller asks for a <c>kid</c> it lacks, at most once per refresh cooldown, shares one fetch among the callers that
/// wait for it, remembers a failed fetch for the cooldown, and lets the last good copy answer until its stale window
/// ends.
/// </summary>
/// <typeparam name="TContent">The type of the fetched body: the parsed document or the bytes as received.</typeparam>
/// <typeparam name="TValue">The type of the answer: the keys of a key set, the metadata of a provider or the bytes of a
/// status list token.</typeparam>
/// <param name="document">The kind of document the telemetry records: a document name of
/// <see cref="DiscoveryMetrics"/>.</param>
/// <param name="timeProvider">The clock that decides when the copy expires.</param>
/// <param name="metrics">The metrics that count each lookup and record each fetch's duration and span.</param>
// See ADR-1679, which holds ADR-1616 decisions 2 to 7, ADR-1665 and ADR-1676 decisions 4 to 6 in this one type, and
// ADR-1637 decisions 1, 6 and 7 for the telemetry.
internal abstract class CachedDocumentSource<TContent, TValue>(
    string document,
    TimeProvider timeProvider,
    DiscoveryMetrics metrics
)
    where TContent : struct
{
    /// <summary>
    /// Gets the kind of document the telemetry records.
    /// </summary>
    private string Document { get; } = document;

    /// <summary>
    /// Gets the clock that decides when the copy expires.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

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
    /// Gets or sets the cached copy, or <see langword="null"/> before the first successful fetch.
    /// </summary>
    private CachedDocument<TValue>? Current { get; set; }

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
    private Lazy<Task<LookupAnswer<TValue>>>? Fetch { get; set; }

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

    /// <summary>
    /// Gets how long after the end of a fetch no fetch for a <c>kid</c> the copy lacks, and none after a failed fetch,
    /// starts.
    /// </summary>
    protected abstract TimeSpan RefreshCooldown { get; }

    /// <summary>
    /// Gets how long past its freshness a copy may answer when a refresh fails.
    /// </summary>
    protected abstract TimeSpan StaleLifetime { get; }

    /// <summary>
    /// Fetches the document, sending the entity tag of the held copy so the server can confirm it.
    /// </summary>
    /// <param name="address">The address of the document.</param>
    /// <param name="etag">The entity tag of the held copy, or <see langword="null"/> when there is none.</param>
    /// <param name="cancellationToken">The token of the shared fetch, which no caller holds.</param>
    /// <returns>The fetched body with its bounded lifetime, or a not-modified answer.</returns>
    /// <exception cref="DiscoveryException">The document could not be fetched or is not acceptable.</exception>
    protected abstract ValueTask<FetchedContent<TContent>> FetchAsync(
        Uri address,
        string? etag,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Reads the answer from a fetched body.
    /// </summary>
    /// <param name="content">The fetched body.</param>
    /// <param name="address">The address of the document, for messages.</param>
    /// <returns>The answer the body yields.</returns>
    /// <exception cref="DiscoveryException">The body does not yield an answer.</exception>
    protected abstract TValue Read(TContent content, Uri address);

    /// <summary>
    /// Creates the copy of an answer fetched at an instant: fresh for the lifetime the HTTP answer states, and answering
    /// for <see cref="StaleLifetime"/> past it when a refresh fails.
    /// </summary>
    /// <param name="value">The answer: read from the body, or the held copy's when the server confirmed it.</param>
    /// <param name="fetched">The answer of the fetch, with its bounded lifetime and its entity tag.</param>
    /// <param name="now">The instant the fetch ended.</param>
    /// <returns>The copy to store.</returns>
    /// <exception cref="DiscoveryException">The answer can't be kept.</exception>
    protected virtual CachedDocument<TValue> CreateCopy(
        TValue value,
        FetchedContent<TContent> fetched,
        DateTimeOffset now
    )
    {
        var expiresAt = SaturatingTime.Add(now, fetched.Lifetime);
        var staleUntil = SaturatingTime.Add(expiresAt, StaleLifetime);
        return new CachedDocument<TValue>(value, expiresAt, staleUntil, fetched.ETag);
    }

    /// <summary>
    /// Determines whether a fresh answer lacks a <c>kid</c> a caller asks for, which a fetch of the document may find.
    /// </summary>
    /// <param name="value">The answer of the cached copy.</param>
    /// <param name="keyId">The <c>kid</c> the caller asks for.</param>
    /// <returns><see langword="true"/> when a fetch may find the <c>kid</c>; <see langword="false"/>, the default,
    /// when the answer holds it or a fetch can't add it.</returns>
    protected virtual bool LacksKey(TValue value, string keyId) => false;

    /// <summary>
    /// Logs that a refresh failed and the last good copy answers.
    /// </summary>
    /// <param name="address">The address of the document, without its query.</param>
    /// <param name="failureCode">The code of the failure.</param>
    /// <param name="staleUntil">The instant after which the copy answers no more.</param>
    protected abstract void LogStaleServed(
        string address,
        string failureCode,
        DateTimeOffset staleUntil
    );

    /// <summary>
    /// Logs that a fetch failed and no copy answers.
    /// </summary>
    /// <param name="address">The address of the document, without its query.</param>
    /// <param name="failure">The failure of the fetch.</param>
    protected abstract void LogFetchFailed(string address, DiscoveryException failure);

    /// <summary>
    /// Counts a lookup that failed before the cache could answer it, such as for an address no fetch may use.
    /// </summary>
    protected void RecordFailedLookup()
    {
        Metrics.RecordLookup(Document, DiscoveryMetrics.Failure);
    }

    // Each answer is counted by how the cache gave it; a lookup its caller's token cancels is not counted, since no
    // document failed to answer it (ADR-1637 decision 7).
    /// <summary>
    /// Gets the answer: the cached copy while it is fresh and, unless the cooldown holds the fetch back, holds the
    /// <c>kid</c> the caller asks for; otherwise the answer of one shared fetch.
    /// </summary>
    /// <param name="address">The address of the document.</param>
    /// <param name="keyId">The <c>kid</c> the caller asks for, or <see langword="null"/> when it asks for none.</param>
    /// <param name="cancellationToken">The caller's token, which stops its wait but never the shared fetch.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="DiscoveryException">The fetch failed and no copy may answer.</exception>
    protected async ValueTask<TValue> GetValueAsync(
        Uri address,
        string? keyId,
        CancellationToken cancellationToken
    )
    {
        var cooldown = RefreshCooldown;
        Lazy<Task<LookupAnswer<TValue>>> fetch;
        lock (Gate)
        {
            var now = TimeProvider.GetUtcNow();
            var coolingDown = LastFetchEnd is { } end && now - end < cooldown;
            var current = Current;

            if (
                current is not null
                && now < current.ExpiresAt
                && (keyId is null || coolingDown || !LacksKey(current.Value, keyId))
            )
            {
                Metrics.RecordLookup(Document, DiscoveryMetrics.Hit);
                return current.Value;
            }

            // Only a failure holds the next fetch back: a copy that expires is fetched again at once, as a status list
            // token is when it passes its exp within the cooldown.
            if (coolingDown && Fetch is null && LastFailure is { } failure)
            {
                if (current is not null && now < current.StaleUntil)
                {
                    Metrics.RecordLookup(Document, DiscoveryMetrics.Stale);
                    return current.Value;
                }

                Metrics.RecordLookup(Document, DiscoveryMetrics.Failure);
                throw new DiscoveryException(failure.Message, failure)
                {
                    FailureCode = failure.FailureCode,
                };
            }

            fetch = Fetch ??= new Lazy<Task<LookupAnswer<TValue>>>(() =>
                FetchAndStoreAsync(address, CancellationToken.None).AsTask()
            );
        }

        var task = fetch.Value;
        LookupAnswer<TValue> answer;
        try
        {
            answer = await task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            Metrics.RecordLookup(Document, DiscoveryMetrics.Failure);
            throw;
        }

        Metrics.RecordLookup(Document, answer.CacheResult);
        return answer.Value;
    }

    /// <summary>
    /// Fetches the document, stores the copy it yields and returns its answer, or answers a failed fetch, and records
    /// the fetch's duration and span. The fetch is shared by every waiting caller, so its token is never a caller's:
    /// one caller's cancellation cannot cancel it.
    /// </summary>
    /// <param name="address">The address of the document.</param>
    /// <param name="cancellationToken">The token of the shared fetch, which no caller holds.</param>
    /// <returns>The answer of the fetched copy, or of the last good copy that answers for a failed fetch, with the
    /// cache result each waiting lookup counts.</returns>
    // The span starts inside this asynchronous method, so the caller's current activity is the same before and after
    // the call, and the span is current while the document is requested (ADR-1637 decision 6). One check, and no span
    // or clock when nothing listens (ADR-1639).
    private async ValueTask<LookupAnswer<TValue>> FetchAndStoreAsync(
        Uri address,
        CancellationToken cancellationToken
    )
    {
        var measurement = Metrics.IsFetchEnabled ? Metrics.StartFetch(Document) : default;
        try
        {
            CachedDocument<TValue>? held;
            lock (Gate)
            {
                held = Current;
            }

            var fetched = await FetchAsync(address, held?.ETag, cancellationToken)
                .ConfigureAwait(false);

            var now = TimeProvider.GetUtcNow();
            var value =
                fetched.NotModified && held is not null
                    ? held.Value
                    : Read(fetched.Content, address);
            var next = CreateCopy(value, fetched, now);

            lock (Gate)
            {
                Current = next;
                LastFailure = null;
                LastFetchEnd = now;
            }

            measurement.RecordSuccess();
            var cacheResult = held is null ? DiscoveryMetrics.Miss : DiscoveryMetrics.Refresh;
            return new LookupAnswer<TValue>(next.Value, cacheResult);
        }
        catch (Exception exception)
        {
            measurement.RecordFailure(exception);
            if (
                exception is DiscoveryException failure
                && TryAnswerFailedFetch(failure, address, out var stale)
            )
            {
                return new LookupAnswer<TValue>(stale, DiscoveryMetrics.Stale);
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
    /// Records a failed fetch, then finds the last good copy while it may still answer, and logs the outcome. The held
    /// copy is dropped when the fetch showed a document with private key material.
    /// </summary>
    /// <param name="exception">The failure of the fetch.</param>
    /// <param name="address">The address of the document, for the log messages.</param>
    /// <param name="value">The answer of the last good copy, when this method returns <see langword="true"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the last good copy answers; <see langword="false"/> when the failure is thrown.
    /// </returns>
    // A document refused for a private key may have disclosed a key the held copy trusts, whatever its kind
    // (ADR-1679 decision 4).
    private bool TryAnswerFailedFetch(
        DiscoveryException exception,
        Uri address,
        [MaybeNullWhen(false)] out TValue value
    )
    {
        CachedDocument<TValue>? held;
        DateTimeOffset now;
        lock (Gate)
        {
            now = TimeProvider.GetUtcNow();
            LastFailure = exception;
            LastFetchEnd = now;
            if (exception.FailureCode == DiscoveryFailureCodes.PrivateKeyRefused)
            {
                Current = null;
            }

            held = Current;
        }

        var redacted = DiscoveryAddress.Redact(address);
        if (held is not null && now < held.StaleUntil)
        {
            LogStaleServed(redacted, exception.FailureCode, held.StaleUntil);
            value = held.Value;
            return true;
        }

        LogFetchFailed(redacted, exception);
        value = default;
        return false;
    }
}
