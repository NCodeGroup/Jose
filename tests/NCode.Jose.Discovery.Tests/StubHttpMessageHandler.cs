// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using NCode.Buffers;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// Answers each request from a queue of canned answers and records the requests it receives, so a test needs no network.
/// </summary>
public sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private Lock Gate { get; } = new();
    private Queue<
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>
    > Answers { get; } = new();
    private List<HttpRequestMessage> RecordedRequests { get; } = [];

    /// <summary>
    /// Gets a copy of the requests received so far, in the order they arrived.
    /// </summary>
    public IReadOnlyList<HttpRequestMessage> Requests
    {
        get
        {
            lock (Gate)
            {
                return [.. RecordedRequests];
            }
        }
    }

    /// <summary>
    /// Creates a <c>200</c> response whose body is the JSON text.
    /// </summary>
    /// <param name="json">The body.</param>
    /// <param name="mediaType">The media type of the body.</param>
    public static HttpResponseMessage Json(
        string json,
        string mediaType = "application/jwk-set+json"
    )
    {
        var content = new StringContent(json, SecureEncoding.UTF8);
        content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
    }

    /// <summary>
    /// Queues a response to answer the next request.
    /// </summary>
    /// <param name="response">The response.</param>
    public void Enqueue(HttpResponseMessage response) =>
        Enqueue((_, _) => Task.FromResult(response));

    /// <summary>
    /// Queues an answer that computes the response of the next request.
    /// </summary>
    /// <param name="answer">The answer.</param>
    public void Enqueue(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> answer
    )
    {
        lock (Gate)
        {
            Answers.Enqueue(answer);
        }
    }

    /// <inheritdoc />
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>? answer;
        lock (Gate)
        {
            RecordedRequests.Add(request);
            Answers.TryDequeue(out answer);
        }

        if (answer is null)
        {
            throw new InvalidOperationException(
                $"No answer is queued for the request to '{request.RequestUri}'."
            );
        }

        return answer(request, cancellationToken);
    }
}
