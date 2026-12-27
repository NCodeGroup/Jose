// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Unicode;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Jose.Discovery.Caching;
using NCode.Jose.Json;
using Polly.Timeout;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Fetches one remote document through the named <c>HttpClient</c> instances and checks the answer: its status, its
/// content type, its size and that it is a JSON object. Every failure is a <see cref="DiscoveryException"/> that names
/// the address without its query.
/// </summary>
/// <param name="httpClientFactory">The factory of the named <c>HttpClient</c> instances.</param>
/// <param name="options">The discovery options that bound the fetch.</param>
/// <param name="timeProvider">The clock that drives the total timeout.</param>
internal class DocumentFetcher(
    IHttpClientFactory httpClientFactory,
    IOptions<DiscoveryOptions> options,
    TimeProvider timeProvider
)
{
    /// <summary>
    /// The number of bytes requested from the body stream at a time.
    /// </summary>
    private const int ReadChunkSize = 8192;

    /// <summary>
    /// Gets the JSON options that refuse a duplicate member in the document.
    /// </summary>
    private static JsonDocumentOptions ParseOptions { get; } =
        new() { AllowDuplicateProperties = false };

    /// <summary>
    /// Gets the factory of the named <c>HttpClient</c> instances.
    /// </summary>
    private IHttpClientFactory HttpClientFactory { get; } = httpClientFactory;

    /// <summary>
    /// Gets the discovery options that bound the fetch.
    /// </summary>
    private IOptions<DiscoveryOptions> OptionsAccessor { get; } = options;

    /// <summary>
    /// Gets the clock that drives the total timeout.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <summary>
    /// Fetches a document, sending the entity tag of the caller's copy so the server can confirm it is still current.
    /// </summary>
    /// <param name="request">The address, the media types and the entity tag of the fetch.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The parsed document with its bounded lifetime, or a not-modified answer.</returns>
    /// <exception cref="DiscoveryException">The document could not be fetched or is not acceptable.</exception>
    public virtual ValueTask<FetchedContent<JsonElement>> FetchAsync(
        DocumentRequest request,
        CancellationToken cancellationToken
    ) => FetchBodyAsync(request, ParseDocument, cancellationToken);

    /// <summary>
    /// Fetches a document and returns its body as received, sending the entity tag of the caller's copy so the server
    /// can confirm it is still current.
    /// </summary>
    /// <param name="request">The address, the media types and the entity tag of the fetch.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The body with its bounded lifetime, or a not-modified answer.</returns>
    /// <exception cref="DiscoveryException">The document could not be fetched or is not acceptable.</exception>
    public virtual ValueTask<FetchedContent<ReadOnlyMemory<byte>>> FetchContentAsync(
        DocumentRequest request,
        CancellationToken cancellationToken
    ) => FetchBodyAsync(request, CopyBody, cancellationToken);

    /// <summary>
    /// Fetches a document and reads its body with the given reader while the body is still in the pooled buffer.
    /// </summary>
    /// <typeparam name="TContent">The type the reader turns the body into.</typeparam>
    /// <param name="request">The address, the media types and the entity tag of the fetch.</param>
    /// <param name="readBody">The reader of the body, given the body and the address that answered.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The read body with its bounded lifetime, or a not-modified answer.</returns>
    /// <exception cref="DiscoveryException">The document could not be fetched or is not acceptable.</exception>
    private async ValueTask<FetchedContent<TContent>> FetchBodyAsync<TContent>(
        DocumentRequest request,
        Func<ReadOnlySequence<byte>, Uri, TContent> readBody,
        CancellationToken cancellationToken
    )
    {
        var address = request.Address;
        if (!DiscoveryAddress.TryParse(address.OriginalString, request.AllowLoopbackHttp, out _))
        {
            throw CreateFailure(
                address,
                "is neither an absolute https address nor an http address on a loopback host that its source allows, without user information or a fragment",
                DiscoveryFailureCodes.AddressRefused
            );
        }

        var settings = OptionsAccessor.Value;
        using var timeout = new CancellationTokenSource(settings.TotalTimeout, TimeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            timeout.Token
        );

        try
        {
            return await FetchCoreAsync(request, settings, readBody, linked.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException exception)
            when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            var timedOut = new TimeoutException(exception.Message, exception);
            throw CreateFailure(
                address,
                "gave no answer within the timeouts",
                DiscoveryFailureCodes.FetchFailed,
                timedOut
            );
        }
    }

    /// <summary>
    /// Sends the request and reads the answer under a token that also covers the total timeout.
    /// </summary>
    /// <typeparam name="TContent">The type the reader turns the body into.</typeparam>
    /// <param name="request">The address, the media types and the entity tag of the fetch.</param>
    /// <param name="settings">The discovery options that bound the fetch.</param>
    /// <param name="readBody">The reader of the body, given the body and the address that answered.</param>
    /// <param name="cancellationToken">The token that covers the caller's cancellation and the total timeout.</param>
    /// <returns>The read body with its bounded lifetime, or a not-modified answer.</returns>
    private async ValueTask<FetchedContent<TContent>> FetchCoreAsync<TContent>(
        DocumentRequest request,
        DiscoveryOptions settings,
        Func<ReadOnlySequence<byte>, Uri, TContent> readBody,
        CancellationToken cancellationToken
    )
    {
        var clientName = request.ClientName
            ?? (
                request.AllowPrivateNetwork
                    ? DiscoveryHttpClientNames.PrivateNetwork
                    : DiscoveryHttpClientNames.Default
            );
        using var client = HttpClientFactory.CreateClient(clientName);

        var address = request.Address;

        // See ADR-1676 decision 3: a fetch follows at most MaxRedirects redirects, each to an address it vets again.
        for (var redirects = 0; ; redirects++)
        {
            using var message = CreateMessage(request, address);
            using var response = await SendAsync(client, message, address, cancellationToken)
                .ConfigureAwait(false);
            var status = (int)response.StatusCode;
            if (IsFollowedRedirect(status) && redirects < request.MaxRedirects)
            {
                address = ReadRedirectTarget(response, address, status);
                continue;
            }

            return await ReadAnswerAsync(
                    request,
                    response,
                    address,
                    settings,
                    readBody,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Checks the final answer of a fetch and reads its body.
    /// </summary>
    /// <typeparam name="TContent">The type the reader turns the body into.</typeparam>
    /// <param name="request">The address, the media types and the entity tag of the fetch.</param>
    /// <param name="response">The answer that is not followed any further.</param>
    /// <param name="address">The address that answered, for messages.</param>
    /// <param name="settings">The discovery options that bound the fetch.</param>
    /// <param name="readBody">The reader of the body, given the body and the address that answered.</param>
    /// <param name="cancellationToken">The token that covers the caller's cancellation and the total timeout.</param>
    /// <returns>The read body with its bounded lifetime, or a not-modified answer.</returns>
    private static async ValueTask<FetchedContent<TContent>> ReadAnswerAsync<TContent>(
        DocumentRequest request,
        HttpResponseMessage response,
        Uri address,
        DiscoveryOptions settings,
        Func<ReadOnlySequence<byte>, Uri, TContent> readBody,
        CancellationToken cancellationToken
    )
    {
        var lifetime = DocumentLifetime.Compute(response, settings);
        var status = (int)response.StatusCode;
        if (status == 304 && request.ETag is not null)
        {
            return new FetchedContent<TContent>(true, default, lifetime, request.ETag);
        }

        if (status is >= 300 and <= 399 and not 304)
        {
            var refusal =
                request.MaxRedirects == 0
                    ? $"answered {status}, a redirect that is never followed"
                    : $"answered {status}, a redirect that is not followed";
            throw CreateFailure(address, refusal, DiscoveryFailureCodes.RedirectRefused);
        }

        if (status != 200)
        {
            throw CreateFailure(address, $"answered {status}", DiscoveryFailureCodes.FetchFailed);
        }

        var contentType = response.Content.Headers.ContentType;
        if (!IsAccepted(contentType, request.MediaTypes))
        {
            throw CreateFailure(
                address,
                "answered a content type or a charset that is not accepted",
                DiscoveryFailureCodes.ContentTypeRefused
            );
        }

        var maxBytes = request.MaxResponseSizeBytes ?? settings.MaxResponseSizeBytes;
        var content = await ReadBodyAsync(response, address, maxBytes, readBody, cancellationToken)
            .ConfigureAwait(false);
        var etag = response.Headers.ETag?.ToString();
        return new FetchedContent<TContent>(false, content, lifetime, etag);
    }

    /// <summary>
    /// Creates the <c>GET</c> request: one <c>Accept</c> per media type and <c>If-None-Match</c> for the held copy.
    /// </summary>
    /// <param name="request">The address, the media types and the entity tag of the fetch.</param>
    /// <param name="address">The address to send the request to: the fetch's, or a redirect's target.</param>
    /// <returns>The request message, which the caller disposes.</returns>
    private static HttpRequestMessage CreateMessage(DocumentRequest request, Uri address)
    {
        var message = new HttpRequestMessage(HttpMethod.Get, address);
        foreach (var mediaType in request.MediaTypes)
        {
            var accept = new MediaTypeWithQualityHeaderValue(mediaType);
            message.Headers.Accept.Add(accept);
        }

        if (request.ETag is not null)
        {
            message.Headers.TryAddWithoutValidation("If-None-Match", request.ETag);
        }

        return message;
    }

    /// <summary>
    /// Determines whether a status is a redirect that a fetch may follow.
    /// </summary>
    /// <param name="status">The status code of the answer.</param>
    /// <returns><see langword="true"/> for a 301, 302, 303, 307 or 308.</returns>
    private static bool IsFollowedRedirect(int status) => status is 301 or 302 or 303 or 307 or 308;

    /// <summary>
    /// Reads the address a redirect names and vets it as a fetch address.
    /// </summary>
    /// <param name="response">The redirect answer.</param>
    /// <param name="address">The address that answered, which resolves a relative location.</param>
    /// <param name="status">The status code of the answer.</param>
    /// <returns>The address to fetch next.</returns>
    /// <exception cref="DiscoveryException">The location is missing or is no absolute https address without user
    /// information or a fragment.</exception>
    private static Uri ReadRedirectTarget(HttpResponseMessage response, Uri address, int status)
    {
        if (response.Headers.Location is { } location)
        {
            var resolved = location.IsAbsoluteUri ? location : new Uri(address, location);
            if (DiscoveryAddress.TryParse(resolved.AbsoluteUri, out var target))
            {
                return target;
            }
        }

        throw CreateFailure(
            address,
            $"answered {status}, a redirect to no absolute https address without user information or a fragment",
            DiscoveryFailureCodes.RedirectRefused
        );
    }

    /// <summary>
    /// Sends the request and turns a transport failure into a <see cref="DiscoveryException"/>.
    /// </summary>
    /// <param name="client">The named client that applies the transport policy.</param>
    /// <param name="message">The request to send.</param>
    /// <param name="address">The address of the document, for messages.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The response, once its headers have arrived.</returns>
    private static async ValueTask<HttpResponseMessage> SendAsync(
        HttpClient client,
        HttpRequestMessage message,
        Uri address,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await client
                .SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (HttpRequestException exception)
            when (exception.InnerException is DiscoveryException refusal)
        {
            throw CreateFailure(
                address,
                "could not be reached, as its host resolves to no address a fetch may reach",
                refusal.FailureCode,
                exception
            );
        }
        catch (HttpRequestException exception)
        {
            throw CreateFailure(
                address,
                "could not be fetched",
                DiscoveryFailureCodes.FetchFailed,
                exception
            );
        }
        catch (TimeoutRejectedException exception)
        {
            var timeout = new TimeoutException(exception.Message, exception);
            throw CreateFailure(
                address,
                "gave no answer within the timeouts",
                DiscoveryFailureCodes.FetchFailed,
                timeout
            );
        }
    }

    /// <summary>
    /// Checks the media type and the charset of the answer against the accepted media types.
    /// </summary>
    /// <param name="contentType">The content type of the answer, or <see langword="null"/> when it has none.</param>
    /// <param name="accepted">The media types the fetch accepts.</param>
    /// <returns><see langword="true"/> when the media type is accepted and the charset, if any, is UTF-8.</returns>
    private static bool IsAccepted(
        MediaTypeHeaderValue? contentType,
        IReadOnlyList<string> accepted
    )
    {
        var mediaType = contentType?.MediaType;
        if (contentType is null || mediaType is null)
        {
            return false;
        }

        var charSet = contentType.CharSet?.Trim('"');
        if (
            contentType.CharSet is not null
            && !string.Equals(charSet, "utf-8", StringComparison.OrdinalIgnoreCase)
        )
        {
            return false;
        }

        foreach (var candidate in accepted)
        {
            if (string.Equals(candidate, mediaType, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Reads the body up to the cap into a pooled buffer and hands it to the reader before the buffer is returned.
    /// </summary>
    /// <typeparam name="TContent">The type the reader turns the body into.</typeparam>
    /// <param name="response">The response whose body is read.</param>
    /// <param name="address">The address of the document, for messages.</param>
    /// <param name="maxBytes">The largest body size allowed, in bytes.</param>
    /// <param name="readBody">The reader of the body, given the body and the address that answered.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>What the reader made of the body.</returns>
    private static async ValueTask<TContent> ReadBodyAsync<TContent>(
        HttpResponseMessage response,
        Uri address,
        int maxBytes,
        Func<ReadOnlySequence<byte>, Uri, TContent> readBody,
        CancellationToken cancellationToken
    )
    {
        var contentLength = response.Content.Headers.ContentLength;
        if (contentLength is { } declared && declared > maxBytes)
        {
            throw CreateTooLarge(address, maxBytes);
        }

        using var body = BufferFactory.CreatePooledBufferWriter(isSensitive: false, ReadChunkSize);

        try
        {
            var stream = await response
                .Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            await using var streamDisposal = stream.ConfigureAwait(false);

            var total = 0L;
            while (true)
            {
                var memory = body.GetMemory(ReadChunkSize);
                var read = await stream.ReadAsync(memory, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                body.Advance(read);
                total += read;
                if (total > maxBytes)
                {
                    throw CreateTooLarge(address, maxBytes);
                }
            }
        }
        // GZipStream and DeflateStream throw InvalidDataException for a corrupt body, and BrotliStream throws
        // InvalidOperationException.
        catch (Exception exception)
            when (exception
                    is IOException
                        or HttpRequestException
                        or InvalidDataException
                        or InvalidOperationException
            )
        {
            throw CreateFailure(
                address,
                "could not be read",
                DiscoveryFailureCodes.FetchFailed,
                exception
            );
        }

        return readBody(body.AsReadOnlySequence, address);
    }

    /// <summary>
    /// Copies a body out of the pooled buffer, so the caller can keep it.
    /// </summary>
    /// <param name="body">The body as received.</param>
    /// <param name="address">The address of the document, which the copy doesn't need.</param>
    /// <returns>The copy of the body.</returns>
    private static ReadOnlyMemory<byte> CopyBody(ReadOnlySequence<byte> body, Uri address) =>
        body.ToArray();

    /// <summary>
    /// Parses a body as a JSON object in valid UTF-8 with no duplicate member and no escape of a UTF-16 surrogate that
    /// is not half of a pair, straight from the pooled buffer.
    /// </summary>
    /// <param name="body">The body as received.</param>
    /// <param name="address">The address of the document, for messages.</param>
    /// <returns>The parsed document.</returns>
    // System.Text.Json checks a string's UTF-8 and its escapes only when the string is read, or when a duplicate
    // member's name is looked for, so the body is checked whole before it is parsed. A body of several segments is
    // copied once, to a buffer that is zeroed, as the parse copies it.
    private static JsonElement ParseDocument(ReadOnlySequence<byte> body, Uri address)
    {
        using var lease = body.GetSpanLease(isSensitive: true);
        var utf8Json = lease.Span;
        // The two checks stay separate, not JsonElements.IsWellFormed, because each failure has its own message.
        if (!Utf8.IsValid(utf8Json))
        {
            throw CreateFailure(
                address,
                "is not valid UTF-8",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        if (JsonElements.HasUnpairedSurrogateEscape(utf8Json))
        {
            throw CreateFailure(
                address,
                "escapes a UTF-16 surrogate that is not half of a pair",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        JsonElement document;
        try
        {
            document = JsonElement.Parse(utf8Json, ParseOptions);
        }
        catch (JsonException exception)
        {
            throw CreateFailure(
                address,
                "is not valid JSON",
                DiscoveryFailureCodes.DocumentInvalid,
                exception
            );
        }

        if (document.ValueKind != JsonValueKind.Object)
        {
            throw CreateFailure(
                address,
                "is not a JSON object",
                DiscoveryFailureCodes.DocumentInvalid
            );
        }

        return document;
    }

    /// <summary>
    /// Creates the failure for a body larger than the cap.
    /// </summary>
    /// <param name="address">The address of the document.</param>
    /// <param name="maxBytes">The largest body size allowed, in bytes.</param>
    /// <returns>The failure to throw.</returns>
    private static DiscoveryException CreateTooLarge(Uri address, int maxBytes)
    {
        return CreateFailure(
            address,
            $"is larger than {maxBytes} bytes",
            DiscoveryFailureCodes.ResponseTooLarge
        );
    }

    /// <summary>
    /// Creates a failure whose message names the address without its query.
    /// </summary>
    /// <param name="address">The address of the document.</param>
    /// <param name="reason">The reason the fetch failed, which completes the sentence of the message.</param>
    /// <param name="failureCode">The stable code of the failure.</param>
    /// <param name="inner">The exception that caused the failure, if any.</param>
    /// <returns>The failure to throw.</returns>
    private static DiscoveryException CreateFailure(
        Uri address,
        string reason,
        string failureCode,
        Exception? inner = null
    )
    {
        var redacted = DiscoveryAddress.Redact(address);
        var message = $"The document at {redacted} {reason}.";
        return inner is null
            ? new DiscoveryException(message) { FailureCode = failureCode }
            : new DiscoveryException(message, inner) { FailureCode = failureCode };
    }
}
