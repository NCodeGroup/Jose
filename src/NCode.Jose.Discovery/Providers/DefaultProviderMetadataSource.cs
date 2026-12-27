// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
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
// See ADR-1616, ADR-1618, ADR-1619 and ADR-1679, and ADR-1637 decisions 1, 6 and 7 for the telemetry.
internal class DefaultProviderMetadataSource(
    ProviderMetadataSourceOptions sourceOptions,
    DocumentFetcher fetcher,
    JsonWebKeySetSourceFactory keySetSourceFactory,
    JsonWebKeySetReader keySetReader,
    IOptions<DiscoveryOptions> options,
    TimeProvider timeProvider,
    ILogger<DefaultProviderMetadataSource> logger,
    DiscoveryMetrics metrics
)
    : CachedDocumentSource<JsonElement, ProviderMetadata>(
        DiscoveryMetrics.ProviderMetadataDocument,
        timeProvider,
        metrics
    ),
        IProviderMetadataSource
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
    /// Gets the logger of the source.
    /// </summary>
    private ILogger<DefaultProviderMetadataSource> Logger { get; } = logger;

    /// <summary>
    /// Gets the lock that guards the key set source and the address it was made for.
    /// </summary>
    private Lock Gate { get; } = new();

    // The members below are guarded by Gate.

    /// <summary>
    /// Gets or sets the key set source of the <c>jwks_uri</c> the current metadata names, or <see langword="null"/>
    /// before the first one is needed.
    /// </summary>
    private IJsonWebKeySetSource? KeySet { get; set; }

    /// <summary>
    /// Gets or sets the address the key set source was made for, or <see langword="null"/> when there is none.
    /// </summary>
    private string? KeySetAddress { get; set; }

    /// <inheritdoc />
    protected override TimeSpan RefreshCooldown => OptionsAccessor.Value.RefreshCooldown;

    /// <inheritdoc />
    protected override TimeSpan StaleLifetime => OptionsAccessor.Value.StaleLifetime;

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
            RecordFailedLookup();
            throw;
        }

        return await GetValueAsync(address, keyId, cancellationToken).ConfigureAwait(false);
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

            // An issuer's AllowPrivateNetwork and AllowLoopbackHttp cover its jwks_uri (ADR-1618 decision 7 and
            // ADR-1728 decision 2).
            var keySetOptions = new JsonWebKeySetSourceOptions
            {
                Address = jwksUri.OriginalString,
                AllowPrivateNetwork = SourceOptions.AllowPrivateNetwork,
                AllowLoopbackHttp = SourceOptions.AllowLoopbackHttp,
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
        var allowLoopbackHttp = sourceOptions.AllowLoopbackHttp;
        if (
            !ProviderMetadataAddress.IsIssuer(issuer, allowLoopbackHttp)
            || !ProviderMetadataAddress.IsKind(kind)
        )
        {
            return null;
        }

        var text = sourceOptions.MetadataAddress ?? ProviderMetadataAddress.Build(issuer, kind);
        return DiscoveryAddress.TryParse(text, allowLoopbackHttp, out var parsed) ? parsed : null;
    }

    /// <inheritdoc />
    protected override ValueTask<FetchedContent<JsonElement>> FetchAsync(
        Uri address,
        string? etag,
        CancellationToken cancellationToken
    )
    {
        var request = new DocumentRequest(
            address,
            SourceOptions.AllowPrivateNetwork,
            MediaTypes,
            etag
        )
        {
            AllowLoopbackHttp = SourceOptions.AllowLoopbackHttp,
        };
        return Fetcher.FetchAsync(request, cancellationToken);
    }

    /// <inheritdoc />
    protected override ProviderMetadata Read(JsonElement content, Uri address)
    {
        return ProviderMetadataReader.Read(
            content,
            address,
            Issuer,
            SourceOptions.Kind,
            KeySetReader,
            allowLoopbackHttp: SourceOptions.AllowLoopbackHttp
        );
    }

    // A document that holds jwks is fetched again for a kid it lacks, at most once per cooldown (ADR-1665).
    /// <inheritdoc />
    protected override bool LacksKey(ProviderMetadata value, string keyId)
    {
        return value.Jwks is { } jwks && !KeyIdMatch.AnyMatch(jwks, keyId);
    }

    /// <inheritdoc />
    protected override void LogStaleServed(
        string address,
        string failureCode,
        DateTimeOffset staleUntil
    )
    {
        Logger.StaleMetadataServed(address, failureCode, staleUntil);
    }

    /// <inheritdoc />
    protected override void LogFetchFailed(string address, DiscoveryException failure)
    {
        Logger.MetadataFetchFailed(address, failure.FailureCode, failure);
    }
}
