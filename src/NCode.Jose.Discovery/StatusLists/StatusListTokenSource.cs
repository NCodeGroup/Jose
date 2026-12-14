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
// See ADR-1676 decisions 2 to 6 and 8, and ADR-1679.
internal class StatusListTokenSource(
    Uri address,
    string mediaType,
    DocumentFetcher fetcher,
    IOptions<StatusListTokenResolverOptions> options,
    TimeProvider timeProvider,
    ILogger<StatusListTokenSource> logger,
    DiscoveryMetrics metrics
)
    : CachedDocumentSource<ReadOnlyMemory<byte>, ReadOnlyMemory<byte>>(
        DiscoveryMetrics.StatusListDocument,
        timeProvider,
        metrics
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
    /// Gets the logger of the source.
    /// </summary>
    private ILogger<StatusListTokenSource> Logger { get; } = logger;

    /// <inheritdoc />
    protected override TimeSpan RefreshCooldown => OptionsAccessor.Value.RefreshCooldown;

    /// <inheritdoc />
    protected override TimeSpan StaleLifetime => OptionsAccessor.Value.StaleLifetime;

    // Each answer is counted by how the cache gave it; a lookup its caller's token cancels is not counted, since no
    // document failed to answer it (ADR-1637 decision 7).
    /// <summary>
    /// Gets the bytes of the status list token: the cached copy while it is fresh, otherwise the result of one shared
    /// fetch.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The bytes of the token as received, never empty.</returns>
    /// <exception cref="DiscoveryException">The token could not be fetched and no copy may answer.</exception>
    public virtual ValueTask<ReadOnlyMemory<byte>> GetTokenAsync(
        CancellationToken cancellationToken
    ) => GetValueAsync(Address, keyId: null, cancellationToken);

    /// <inheritdoc />
    protected override ValueTask<FetchedContent<ReadOnlyMemory<byte>>> FetchAsync(
        Uri address,
        string? etag,
        CancellationToken cancellationToken
    )
    {
        var settings = OptionsAccessor.Value;
        var request = new DocumentRequest(address, false, MediaTypes, etag)
        {
            ClientName = DiscoveryHttpClientNames.StatusList,
            MaxRedirects = settings.MaxRedirects,
            MaxResponseSizeBytes = settings.MaxResponseSizeBytes,
        };
        return Fetcher.FetchContentAsync(request, cancellationToken);
    }

    /// <inheritdoc />
    protected override ReadOnlyMemory<byte> Read(ReadOnlyMemory<byte> content, Uri address)
    {
        if (content.IsEmpty)
        {
            var redacted = DiscoveryAddress.Redact(address);
            throw new DiscoveryException($"The status list token at {redacted} is empty.")
            {
                FailureCode = DiscoveryFailureCodes.DocumentInvalid,
            };
        }

        return content;
    }

    /// <summary>
    /// Creates the copy of a token fetched at an instant: fresh for its <c>ttl</c>, else until its <c>exp</c>, else for
    /// the HTTP lifetime, and never past its <c>exp</c>.
    /// </summary>
    /// <param name="value">The token: as received, or the held copy's when the server confirmed it.</param>
    /// <param name="fetched">The answer of the fetch, with its bounded lifetime and its entity tag.</param>
    /// <param name="now">The instant the fetch ended.</param>
    /// <returns>The copy to store.</returns>
    /// <exception cref="DiscoveryException">The token is past its <c>exp</c>.</exception>
    protected override CachedDocument<ReadOnlyMemory<byte>> CreateCopy(
        ReadOnlyMemory<byte> value,
        FetchedContent<ReadOnlyMemory<byte>> fetched,
        DateTimeOffset now
    )
    {
        var settings = OptionsAccessor.Value;
        var answer = fetched with { Content = value };
        var next = StatusListTokenCopy.Create(answer, MediaType, now, settings);

        // Every lifetime is at least MinimumLifetime, so only a token past its exp gives a copy that can't answer now.
        if (now >= next.StaleUntil)
        {
            var redacted = DiscoveryAddress.Redact(Address);
            throw new DiscoveryException($"The status list token at {redacted} is past its exp.")
            {
                FailureCode = DiscoveryFailureCodes.DocumentInvalid,
            };
        }

        return next;
    }

    /// <inheritdoc />
    protected override void LogStaleServed(
        string address,
        string failureCode,
        DateTimeOffset staleUntil
    )
    {
        Logger.StaleStatusListServed(address, failureCode, staleUntil);
    }

    /// <inheritdoc />
    protected override void LogFetchFailed(string address, DiscoveryException failure)
    {
        Logger.StatusListFetchFailed(address, failure.FailureCode, failure);
    }
}
