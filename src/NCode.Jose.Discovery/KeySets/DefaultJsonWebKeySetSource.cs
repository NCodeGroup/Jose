// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Caching;
using NCode.Jose.Discovery.Logging;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.KeySets;

/// <summary>
/// Provides the public keys of one remote key set from a cached copy. The source refreshes the copy when it expires or
/// when a caller asks for an unknown <c>kid</c>, at most once per refresh cooldown, shares one fetch among the callers
/// that wait for it, and lets a stale copy answer when a refresh fails.
/// </summary>
/// <param name="sourceOptions">The options of this source: its address and the private network it may reach.</param>
/// <param name="fetcher">The fetcher that gets and checks the document.</param>
/// <param name="reader">The reader that turns the document into public keys.</param>
/// <param name="options">The discovery options that hold the cooldown and the stale lifetime.</param>
/// <param name="timeProvider">The clock that decides when the copy expires.</param>
/// <param name="logger">The logger of the source.</param>
/// <param name="metrics">The metrics that count each lookup and record each fetch's duration and span.</param>
// See ADR-1616 and ADR-1619, and ADR-1637 decisions 1, 6 and 7 for the telemetry.
internal class DefaultJsonWebKeySetSource(
    JsonWebKeySetSourceOptions sourceOptions,
    DocumentFetcher fetcher,
    JsonWebKeySetReader reader,
    IOptions<DiscoveryOptions> options,
    TimeProvider timeProvider,
    ILogger<DefaultJsonWebKeySetSource> logger,
    DiscoveryMetrics metrics
) : IJsonWebKeySetSource
{
    /// <summary>
    /// Gets the media types a fetch accepts for a key set.
    /// </summary>
    private static IReadOnlyList<string> MediaTypes { get; } =
    [DiscoveryMediaTypes.JwkSet, DiscoveryMediaTypes.Json];

    /// <summary>
    /// Gets the options of this source: its address and the private network it may reach.
    /// </summary>
    private JsonWebKeySetSourceOptions SourceOptions { get; } = sourceOptions;

    /// <summary>
    /// Gets the address of the key set, parsed once, or <see langword="null"/> when it is not an address a fetch may
    /// use.
    /// </summary>
    private Uri? Address { get; } =
        DiscoveryAddress.TryParse(sourceOptions.Address, out var parsed) ? parsed : null;

    /// <summary>
    /// Gets the fetcher that gets and checks the document.
    /// </summary>
    private DocumentFetcher Fetcher { get; } = fetcher;

    /// <summary>
    /// Gets the reader that turns the document into public keys.
    /// </summary>
    private JsonWebKeySetReader Reader { get; } = reader;

    /// <summary>
    /// Gets the discovery options that hold the cooldown and the stale lifetime.
    /// </summary>
    private IOptions<DiscoveryOptions> OptionsAccessor { get; } = options;

    /// <summary>
    /// Gets the clock that decides when the copy expires.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Gets the logger of the source.
    /// </summary>
    private ILogger<DefaultJsonWebKeySetSource> Logger { get; } = logger;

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
    /// Gets or sets the cached copy of the key set, or <see langword="null"/> before the first successful fetch.
    /// </summary>
    private CachedKeySet? Current { get; set; }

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
    private Lazy<Task<LookupAnswer<IReadOnlyCollection<SecretKey>>>>? Fetch { get; set; }

    // Each answer is counted by how the cache gave it; a lookup its caller's token cancels is not counted, since no
    // document failed to answer it (ADR-1637 decision 7).
    /// <inheritdoc />
    public virtual async ValueTask<IReadOnlyCollection<SecretKey>> GetKeysAsync(
        string? keyId,
        CancellationToken cancellationToken
    )
    {
        if (Address is not { } address)
        {
            Metrics.RecordLookup(DiscoveryMetrics.KeySetDocument, DiscoveryMetrics.Failure);
            throw new DiscoveryException(
                "The address of the key set source is not an absolute https address without user information or a fragment."
            )
            {
                FailureCode = DiscoveryFailureCodes.AddressRefused,
            };
        }

        var settings = OptionsAccessor.Value;
        Lazy<Task<LookupAnswer<IReadOnlyCollection<SecretKey>>>> fetch;
        lock (Gate)
        {
            var now = TimeProvider.GetUtcNow();
            var coolingDown = LastFetchEnd is { } end && now - end < settings.RefreshCooldown;
            var current = Current;

            if (
                current is not null
                && now < current.ExpiresAt
                && (keyId is null || coolingDown || current.Contains(keyId))
            )
            {
                Metrics.RecordLookup(DiscoveryMetrics.KeySetDocument, DiscoveryMetrics.Hit);
                return current.Keys;
            }

            if (coolingDown && Fetch is null && LastFailure is { } failure)
            {
                if (current is not null && now < current.StaleUntil(settings.StaleLifetime))
                {
                    Metrics.RecordLookup(DiscoveryMetrics.KeySetDocument, DiscoveryMetrics.Stale);
                    return current.Keys;
                }

                Metrics.RecordLookup(DiscoveryMetrics.KeySetDocument, DiscoveryMetrics.Failure);
                throw new DiscoveryException(failure.Message, failure)
                {
                    FailureCode = failure.FailureCode,
                };
            }

            fetch = Fetch ??= new Lazy<Task<LookupAnswer<IReadOnlyCollection<SecretKey>>>>(() =>
                FetchAndStoreAsync(address, CancellationToken.None).AsTask()
            );
        }

        var task = fetch.Value;
        LookupAnswer<IReadOnlyCollection<SecretKey>> answer;
        try
        {
            answer = await task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            Metrics.RecordLookup(DiscoveryMetrics.KeySetDocument, DiscoveryMetrics.Failure);
            throw;
        }

        Metrics.RecordLookup(DiscoveryMetrics.KeySetDocument, answer.CacheResult);
        return answer.Value;
    }

    /// <summary>
    /// Fetches the document, stores the copy it yields and returns its keys, or answers a failed fetch, and records the
    /// fetch's duration and span. The fetch is shared by every waiting caller, so its token is never a caller's: one
    /// caller's cancellation cannot cancel it.
    /// </summary>
    /// <param name="address">The address of the key set.</param>
    /// <param name="cancellationToken">The token of the shared fetch, which no caller holds.</param>
    /// <returns>The keys of the fetched copy, or of the last good copy that answers for a failed fetch, with the cache
    /// result each waiting lookup counts.</returns>
    // The span starts inside this asynchronous method, so the caller's current activity is the same before and after
    // the call, and the span is current while the document is requested (ADR-1637 decision 6). One check, and no span
    // or clock when nothing listens (ADR-1639).
    private async ValueTask<LookupAnswer<IReadOnlyCollection<SecretKey>>> FetchAndStoreAsync(
        Uri address,
        CancellationToken cancellationToken
    )
    {
        var measurement = Metrics.IsFetchEnabled
            ? Metrics.StartFetch(DiscoveryMetrics.KeySetDocument)
            : default;
        try
        {
            CachedKeySet? held;
            lock (Gate)
            {
                held = Current;
            }

            var request = new DocumentRequest(
                address,
                SourceOptions.AllowPrivateNetwork,
                MediaTypes,
                held?.ETag
            );
            var fetched = await Fetcher
                .FetchAsync(request, cancellationToken)
                .ConfigureAwait(false);

            var now = TimeProvider.GetUtcNow();
            var expiresAt = ExpiryTime.Add(now, fetched.Lifetime);
            CachedKeySet next;
            if (fetched.NotModified && held is not null)
            {
                next = held with { ExpiresAt = expiresAt };
            }
            else
            {
                var keys = Reader.Read(fetched.Document, address);
                next = new CachedKeySet(keys, expiresAt, fetched.ETag);
            }

            lock (Gate)
            {
                Current = next;
                LastFailure = null;
                LastFetchEnd = now;
            }

            measurement.RecordSuccess();
            var cacheResult = held is null ? DiscoveryMetrics.Miss : DiscoveryMetrics.Refresh;
            return new LookupAnswer<IReadOnlyCollection<SecretKey>>(next.Keys, cacheResult);
        }
        catch (Exception exception)
        {
            measurement.RecordFailure(exception);
            if (
                exception is DiscoveryException failure
                && TryAnswerFailedFetch(failure, address, out var stale)
            )
            {
                return new LookupAnswer<IReadOnlyCollection<SecretKey>>(
                    stale,
                    DiscoveryMetrics.Stale
                );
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
    /// copy is dropped when the fetch showed a set with private key material.
    /// </summary>
    /// <param name="exception">The failure of the fetch.</param>
    /// <param name="address">The address of the key set, for the log messages.</param>
    /// <param name="keys">The keys of the last good copy, when this method returns <see langword="true"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the last good copy answers; <see langword="false"/> when the failure is thrown.
    /// </returns>
    private bool TryAnswerFailedFetch(
        DiscoveryException exception,
        Uri address,
        [NotNullWhen(true)] out IReadOnlyCollection<SecretKey>? keys
    )
    {
        var settings = OptionsAccessor.Value;
        CachedKeySet? held;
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
        if (held is not null)
        {
            var staleUntil = held.StaleUntil(settings.StaleLifetime);
            if (now < staleUntil)
            {
                Logger.StaleKeySetServed(redacted, exception.FailureCode, staleUntil);
                keys = held.Keys;
                return true;
            }
        }

        Logger.KeySetFetchFailed(redacted, exception.FailureCode, exception);
        keys = null;
        return false;
    }
}
