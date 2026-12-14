// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Caching;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.Discovery.Logging;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Secrets.Keys;

namespace NCode.Jose.Discovery.Providers;

/// <summary>
/// Provides the metadata of one configured issuer from a cached copy, and the public keys of the key set its
/// <c>jwks_uri</c> names or, for JWT VC Issuer Metadata, of its <c>jwks</c>. The source refreshes the metadata when it
/// expires, or when its <c>jwks</c> lacks a <c>kid</c> a caller asks for, at most once per refresh cooldown, shares one
/// fetch among the callers that wait for it, and lets a stale copy answer when a refresh fails.
/// </summary>
/// <param name="sourceOptions">The options of this source: its issuer, kind, address and private network.</param>
/// <param name="fetcher">The fetcher that gets and checks the document.</param>
/// <param name="keySetSourceFactory">The factory of the key set source of the <c>jwks_uri</c> the metadata names.</param>
/// <param name="keySetReader">The reader that screens and imports the keys of a <c>jwks</c> the metadata holds.</param>
/// <param name="options">The discovery options that hold the cooldown and the stale lifetime.</param>
/// <param name="timeProvider">The clock that decides when the copy expires.</param>
/// <param name="logger">The logger of the source.</param>
/// <param name="metrics">The metrics that count each lookup and record each fetch's duration and span.</param>
// See ADR-1616, ADR-1618 and ADR-1619, and ADR-1637 decisions 1, 6 and 7 for the telemetry.
internal class DefaultProviderMetadataSource(
    ProviderMetadataSourceOptions sourceOptions,
    DocumentFetcher fetcher,
    JsonWebKeySetSourceFactory keySetSourceFactory,
    JsonWebKeySetReader keySetReader,
    IOptions<DiscoveryOptions> options,
    TimeProvider timeProvider,
    ILogger<DefaultProviderMetadataSource> logger,
    DiscoveryMetrics metrics
) : IProviderMetadataSource
{
    /// <summary>
    /// Gets the media types a fetch accepts for a metadata document.
    /// </summary>
    private static IReadOnlyList<string> MediaTypes { get; } = [DiscoveryMediaTypes.Json];

    /// <summary>
    /// Gets the options of this source: its issuer, kind, address and private network.
    /// </summary>
    private ProviderMetadataSourceOptions SourceOptions { get; } = sourceOptions;

    /// <inheritdoc />
    public string Issuer { get; } = sourceOptions.Issuer ?? string.Empty;

    /// <summary>
    /// Gets the address of the metadata document, parsed once, or <see langword="null"/> when the issuer, the kind or
    /// the metadata address is not one a fetch may use.
    /// </summary>
    private Uri? Address { get; } = ResolveAddress(sourceOptions);

    /// <summary>
    /// Gets the fetcher that gets and checks the document.
    /// </summary>
    private DocumentFetcher Fetcher { get; } = fetcher;

    /// <summary>
    /// Gets the factory of the key set source of the <c>jwks_uri</c> the metadata names.
    /// </summary>
    private JsonWebKeySetSourceFactory KeySetSourceFactory { get; } = keySetSourceFactory;

    /// <summary>
    /// Gets the reader that screens and imports the keys of a <c>jwks</c> the metadata holds.
    /// </summary>
    private JsonWebKeySetReader KeySetReader { get; } = keySetReader;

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
    private ILogger<DefaultProviderMetadataSource> Logger { get; } = logger;

    /// <summary>
    /// Gets the metrics that count each lookup and record each fetch's duration and span.
    /// </summary>
    private DiscoveryMetrics Metrics { get; } = metrics;

    /// <summary>
    /// Gets the lock that guards the cached copy, the last failure, the shared fetch and the key set source.
    /// </summary>
    private Lock Gate { get; } = new();

    // The members below are guarded by Gate.

    /// <summary>
    /// Gets or sets the cached copy of the metadata, or <see langword="null"/> before the first successful fetch.
    /// </summary>
    private CachedMetadata? Current { get; set; }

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
    private Lazy<Task<LookupAnswer<ProviderMetadata>>>? Fetch { get; set; }

    /// <summary>
    /// Gets or sets the key set source of the <c>jwks_uri</c> the current metadata names, or <see langword="null"/>
    /// before the first one is needed.
    /// </summary>
    private IJsonWebKeySetSource? KeySet { get; set; }

    /// <summary>
    /// Gets or sets the address the key set source was made for, or <see langword="null"/> when there is none.
    /// </summary>
    private string? KeySetAddress { get; set; }

    // Each answer is counted by how the cache gave it; a lookup its caller's token cancels is not counted, since no
    // document failed to answer it (ADR-1637 decision 7).
    /// <inheritdoc />
    public virtual ValueTask<ProviderMetadata> GetMetadataAsync(
        CancellationToken cancellationToken
    ) => LookupAsync(keyId: null, cancellationToken);

    /// <summary>
    /// Answers the metadata from the cached copy, or fetches the document when the copy has expired or, outside the
    /// refresh cooldown, when its <c>jwks</c> lacks <paramref name="keyId"/>.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> the caller asks for, or <see langword="null"/> when it asks for none.</param>
    /// <param name="cancellationToken">The caller's token, which stops its wait but never the shared fetch.</param>
    /// <returns>The metadata.</returns>
    /// <exception cref="DiscoveryException">
    /// The address is refused, or the fetch failed and no copy may answer.
    /// </exception>
    // A rotated key of a JWT VC Issuer Metadata document's jwks is found as a jwks_uri set's is: by a fetch once per
    // cooldown. See ADR-1616, ADR-1652 decision 2 and ADR-1665.
    private async ValueTask<ProviderMetadata> LookupAsync(
        string? keyId,
        CancellationToken cancellationToken
    )
    {
        Uri address;
        try
        {
            address = RequireAddress();
        }
        catch (DiscoveryException)
        {
            Metrics.RecordLookup(
                DiscoveryMetrics.ProviderMetadataDocument,
                DiscoveryMetrics.Failure
            );
            throw;
        }

        var settings = OptionsAccessor.Value;
        Lazy<Task<LookupAnswer<ProviderMetadata>>> fetch;
        lock (Gate)
        {
            var now = TimeProvider.GetUtcNow();
            var coolingDown = LastFetchEnd is { } end && now - end < settings.RefreshCooldown;
            var current = Current;

            if (
                current is not null
                && now < current.ExpiresAt
                && (keyId is null || coolingDown || !current.LacksJwksKey(keyId))
            )
            {
                Metrics.RecordLookup(
                    DiscoveryMetrics.ProviderMetadataDocument,
                    DiscoveryMetrics.Hit
                );
                return current.Metadata;
            }

            if (coolingDown && Fetch is null && LastFailure is { } failure)
            {
                if (current is not null && now < current.StaleUntil(settings.StaleLifetime))
                {
                    Metrics.RecordLookup(
                        DiscoveryMetrics.ProviderMetadataDocument,
                        DiscoveryMetrics.Stale
                    );
                    return current.Metadata;
                }

                Metrics.RecordLookup(
                    DiscoveryMetrics.ProviderMetadataDocument,
                    DiscoveryMetrics.Failure
                );
                throw new DiscoveryException(failure.Message, failure)
                {
                    FailureCode = failure.FailureCode,
                };
            }

            fetch = Fetch ??= new Lazy<Task<LookupAnswer<ProviderMetadata>>>(() =>
                FetchAndStoreAsync(address, CancellationToken.None).AsTask()
            );
        }

        var task = fetch.Value;
        LookupAnswer<ProviderMetadata> answer;
        try
        {
            answer = await task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            Metrics.RecordLookup(
                DiscoveryMetrics.ProviderMetadataDocument,
                DiscoveryMetrics.Failure
            );
            throw;
        }

        Metrics.RecordLookup(DiscoveryMetrics.ProviderMetadataDocument, answer.CacheResult);
        return answer.Value;
    }

    /// <inheritdoc />
    public virtual async ValueTask<IReadOnlyCollection<SecretKey>> GetKeysAsync(
        string? keyId,
        CancellationToken cancellationToken
    )
    {
        var address = RequireAddress();
        var metadata = await LookupAsync(keyId, cancellationToken).ConfigureAwait(false);

        // A JWT VC Issuer Metadata document's jwks is the key set, kept with its document. See ADR-1652 decision 2.
        if (metadata.Jwks is { } jwks)
        {
            return jwks;
        }

        if (metadata.JwksUri is not { } jwksUri)
        {
            var redacted = DiscoveryAddress.Redact(address);
            throw new DiscoveryException(
                $"The provider metadata at {redacted} names no 'jwks_uri'."
            )
            {
                FailureCode = DiscoveryFailureCodes.DocumentInvalid,
            };
        }

        var keySet = GetKeySet(jwksUri);
        return await keySet.GetKeysAsync(keyId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Finds the address of the metadata document, which every fetch needs.
    /// </summary>
    /// <returns>The parsed address of the metadata document.</returns>
    /// <exception cref="DiscoveryException">
    /// The issuer, the kind or the metadata address is not one a fetch may use.
    /// </exception>
    private Uri RequireAddress()
    {
        if (Address is not { } address)
        {
            throw new DiscoveryException(
                "The issuer, the kind or the metadata address of the provider metadata source is not one a fetch may use."
            )
            {
                FailureCode = DiscoveryFailureCodes.AddressRefused,
            };
        }

        return address;
    }

    /// <summary>
    /// Finds the key set source of the address, making a new one when the metadata now names another address.
    /// </summary>
    /// <param name="jwksUri">The <c>jwks_uri</c> the current metadata names.</param>
    /// <returns>The key set source of the address.</returns>
    private IJsonWebKeySetSource GetKeySet(Uri jwksUri)
    {
        lock (Gate)
        {
            if (
                KeySet is { } existing
                && string.Equals(KeySetAddress, jwksUri.OriginalString, StringComparison.Ordinal)
            )
            {
                return existing;
            }

            var keySetOptions = new JsonWebKeySetSourceOptions
            {
                Address = jwksUri.OriginalString,
                AllowPrivateNetwork = SourceOptions.AllowPrivateNetwork,
            };
            var created = KeySetSourceFactory.Create(keySetOptions);
            KeySet = created;
            KeySetAddress = jwksUri.OriginalString;
            return created;
        }
    }

    /// <summary>
    /// Finds the address of the metadata document the options name.
    /// </summary>
    /// <param name="sourceOptions">The options of the source.</param>
    /// <returns>The parsed address, or <see langword="null"/> when a fetch may not use it.</returns>
    private static Uri? ResolveAddress(ProviderMetadataSourceOptions sourceOptions)
    {
        var issuer = sourceOptions.Issuer;
        var kind = sourceOptions.Kind;
        if (!ProviderMetadataAddress.IsIssuer(issuer) || !ProviderMetadataAddress.IsKind(kind))
        {
            return null;
        }

        var text = sourceOptions.MetadataAddress ?? ProviderMetadataAddress.Build(issuer, kind);
        return DiscoveryAddress.TryParse(text, out var parsed) ? parsed : null;
    }

    /// <summary>
    /// Fetches the document, stores the copy it yields and returns its metadata, or answers a failed fetch, and records
    /// the fetch's duration and span. The fetch is shared by every waiting caller, so its token is never a caller's:
    /// one caller's cancellation cannot cancel it.
    /// </summary>
    /// <param name="address">The address of the metadata document.</param>
    /// <param name="cancellationToken">The token of the shared fetch, which no caller holds.</param>
    /// <returns>The metadata of the fetched copy, or of the last good copy that answers for a failed fetch, with the
    /// cache result each waiting lookup counts.</returns>
    // The span starts inside this asynchronous method, so the caller's current activity is the same before and after
    // the call, and the span is current while the document is requested (ADR-1637 decision 6). One check, and no span
    // or clock when nothing listens (ADR-1639).
    private async ValueTask<LookupAnswer<ProviderMetadata>> FetchAndStoreAsync(
        Uri address,
        CancellationToken cancellationToken
    )
    {
        var measurement = Metrics.IsFetchEnabled
            ? Metrics.StartFetch(DiscoveryMetrics.ProviderMetadataDocument)
            : default;
        try
        {
            CachedMetadata? held;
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
            CachedMetadata next;
            if (fetched.NotModified && held is not null)
            {
                next = held with { ExpiresAt = expiresAt };
            }
            else
            {
                var metadata = ProviderMetadataReader.Read(
                    fetched.Document,
                    address,
                    Issuer,
                    SourceOptions.Kind,
                    KeySetReader
                );
                next = new CachedMetadata(metadata, expiresAt, fetched.ETag);
            }

            lock (Gate)
            {
                Current = next;
                LastFailure = null;
                LastFetchEnd = now;
            }

            measurement.RecordSuccess();
            var cacheResult = held is null ? DiscoveryMetrics.Miss : DiscoveryMetrics.Refresh;
            return new LookupAnswer<ProviderMetadata>(next.Metadata, cacheResult);
        }
        catch (Exception exception)
        {
            measurement.RecordFailure(exception);
            if (
                exception is DiscoveryException failure
                && TryAnswerFailedFetch(failure, address, out var stale)
            )
            {
                return new LookupAnswer<ProviderMetadata>(stale, DiscoveryMetrics.Stale);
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
    /// Records a failed fetch, then finds the last good copy while it may still answer, and logs the outcome.
    /// </summary>
    /// <param name="exception">The failure of the fetch.</param>
    /// <param name="address">The address of the metadata document, for the log messages.</param>
    /// <param name="metadata">The metadata of the last good copy, when this method returns <see langword="true"/>.</param>
    /// <returns>
    /// <see langword="true"/> when the last good copy answers; <see langword="false"/> when the failure is thrown.
    /// </returns>
    private bool TryAnswerFailedFetch(
        DiscoveryException exception,
        Uri address,
        [NotNullWhen(true)] out ProviderMetadata? metadata
    )
    {
        var settings = OptionsAccessor.Value;
        CachedMetadata? held;
        DateTimeOffset now;
        lock (Gate)
        {
            now = TimeProvider.GetUtcNow();
            LastFailure = exception;
            LastFetchEnd = now;
            held = Current;
        }

        var redacted = DiscoveryAddress.Redact(address);
        if (held is not null)
        {
            var staleUntil = held.StaleUntil(settings.StaleLifetime);
            if (now < staleUntil)
            {
                Logger.StaleMetadataServed(redacted, exception.FailureCode, staleUntil);
                metadata = held.Metadata;
                return true;
            }
        }

        Logger.MetadataFetchFailed(redacted, exception.FailureCode, exception);
        metadata = null;
        return false;
    }
}
