// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Polly;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Sends each request of a fetch through the resilience pipeline, so every attempt and the whole call are bounded.
/// </summary>
/// <param name="pipeline">The resilience pipeline that every attempt and the whole call pass through.</param>
internal class DiscoveryResilienceHandler(ResiliencePipeline<HttpResponseMessage> pipeline)
    : DelegatingHandler
{
    private ResiliencePipeline<HttpResponseMessage> Pipeline { get; } = pipeline;

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        var state = (Handler: this, Request: request);
        return await Pipeline.ExecuteAsync(
            static (state, token) => state.Handler.SendAttemptAsync(state.Request, token),
            state,
            cancellationToken
        );
    }

    /// <summary>
    /// Sends one attempt of the request to the inner handler.
    /// </summary>
    private ValueTask<HttpResponseMessage> SendAttemptAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        var attempt = base.SendAsync(request, cancellationToken);
        return new ValueTask<HttpResponseMessage>(attempt);
    }
}
