// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using NCode.Buffers;

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Answers every request with a JWK Set and counts the requests, marking the answer to one address as not to be
/// cached, so a key set source at that address fetches the set again on every lookup.
/// </summary>
/// <param name="uncachedAddress">The address whose answer carries <c>Cache-Control: no-cache</c>.</param>
internal sealed class KeySetHandler(string uncachedAddress) : HttpMessageHandler
{
    /// <summary>
    /// Gets the address whose answer carries <c>Cache-Control: no-cache</c>.
    /// </summary>
    private string UncachedAddress { get; } = uncachedAddress;

    /// <summary>
    /// Gets or sets the JWK Set document each answer holds.
    /// </summary>
    public string KeySet { get; set; } = """{"keys":[]}""";

    /// <summary>
    /// Gets the number of requests the handler has answered.
    /// </summary>
    public int Requests { get; private set; }

    /// <inheritdoc />
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        Requests++;
        var content = new StringContent(KeySet, SecureEncoding.UTF8);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/jwk-set+json");
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        if (request.RequestUri?.AbsoluteUri == UncachedAddress)
            response.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true };
        return Task.FromResult(response);
    }
}
