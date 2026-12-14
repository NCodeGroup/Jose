// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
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
// See ADR-1616, ADR-1619 and ADR-1679, and ADR-1637 decisions 1, 6 and 7 for the telemetry.
internal class DefaultJsonWebKeySetSource(
    JsonWebKeySetSourceOptions sourceOptions,
    DocumentFetcher fetcher,
    JsonWebKeySetReader reader,
    IOptions<DiscoveryOptions> options,
    TimeProvider timeProvider,
    ILogger<DefaultJsonWebKeySetSource> logger,
    DiscoveryMetrics metrics
)
    : CachedDocumentSource<JsonElement, IReadOnlyCollection<SecretKey>>(
        DiscoveryMetrics.KeySetDocument,
        timeProvider,
        metrics
    ),
        IJsonWebKeySetSource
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
    /// Gets the logger of the source.
    /// </summary>
    private ILogger<DefaultJsonWebKeySetSource> Logger { get; } = logger;

    /// <inheritdoc />
    protected override TimeSpan RefreshCooldown => OptionsAccessor.Value.RefreshCooldown;

    /// <inheritdoc />
    protected override TimeSpan StaleLifetime => OptionsAccessor.Value.StaleLifetime;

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
            RecordFailedLookup();
            throw new DiscoveryException(
                "The address of the key set source is not an absolute https address without user information or a fragment."
            )
            {
                FailureCode = DiscoveryFailureCodes.AddressRefused,
            };
        }

        return await GetValueAsync(address, keyId, cancellationToken).ConfigureAwait(false);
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
        );
        return Fetcher.FetchAsync(request, cancellationToken);
    }

    /// <inheritdoc />
    protected override IReadOnlyCollection<SecretKey> Read(JsonElement content, Uri address)
    {
        return Reader.Read(content, address);
    }

    /// <inheritdoc />
    protected override bool LacksKey(IReadOnlyCollection<SecretKey> value, string keyId)
    {
        foreach (var key in value)
        {
            if (string.Equals(key.Metadata.KeyId, keyId, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    /// <inheritdoc />
    protected override void LogStaleServed(
        string address,
        string failureCode,
        DateTimeOffset staleUntil
    )
    {
        Logger.StaleKeySetServed(address, failureCode, staleUntil);
    }

    /// <inheritdoc />
    protected override void LogFetchFailed(string address, DiscoveryException failure)
    {
        Logger.KeySetFetchFailed(address, failure.FailureCode, failure);
    }
}
