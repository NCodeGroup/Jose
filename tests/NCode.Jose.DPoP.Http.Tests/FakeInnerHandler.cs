// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jose.DPoP.Http.Tests;

/// <summary>
/// Stands in for the inner handler: records each request that reaches it and answers from a queue.
/// </summary>
public sealed class FakeInnerHandler : HttpMessageHandler
{
    /// <summary>
    /// Gets the answers not yet sent, in the order they will be sent.
    /// </summary>
    private Queue<HttpResponseMessage> Answers { get; } = new();

    /// <summary>
    /// Gets what each request carried when it arrived, in the order they arrived.
    /// </summary>
    public List<SentRequest> Requests { get; } = [];

    /// <summary>
    /// Queues the answer to send for a request that has no earlier answer waiting.
    /// </summary>
    /// <param name="response">The answer to send.</param>
    public void Enqueue(HttpResponseMessage response) => Answers.Enqueue(response);

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        var proofs = request.Headers.TryGetValues("DPoP", out var values) ? values.ToList() : [];

        string? body = null;
        if (request.Content is ByteArrayContent content)
        {
            body = await content.ReadAsStringAsync(cancellationToken);
        }

        Requests.Add(new SentRequest(proofs, request.Headers.Authorization?.ToString(), body));

        if (!Answers.TryDequeue(out var answer))
        {
            throw new InvalidOperationException($"No answer is queued for {request.RequestUri}.");
        }

        return answer;
    }
}
