// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using Polly;
using Polly.Retry;
using Polly.Timeout;

namespace NCode.Jose.Discovery.Transport;

/// <summary>
/// Builds the resilience pipeline that bounds each request of a fetch: a total timeout, retries of the transient
/// failures and a timeout of each attempt.
/// </summary>
internal static class DiscoveryPipeline
{
    /// <summary>
    /// Creates the pipeline of a fetch.
    /// </summary>
    /// <param name="options">The discovery options that hold the timeouts and the retry settings.</param>
    /// <param name="timeProvider">The time provider that drives the timeouts and the delays.</param>
    /// <returns>The new pipeline.</returns>
    public static ResiliencePipeline<HttpResponseMessage> Create(
        DiscoveryOptions options,
        TimeProvider timeProvider
    )
    {
        var builder = new ResiliencePipelineBuilder<HttpResponseMessage>
        {
            TimeProvider = timeProvider,
        };

        builder.AddTimeout(options.TotalTimeout);

        if (options.MaxRetryAttempts > 0)
        {
            var retry = new RetryStrategyOptions<HttpResponseMessage>
            {
                MaxRetryAttempts = options.MaxRetryAttempts,
                Delay = options.RetryDelay,
                BackoffType = DelayBackoffType.Exponential,
                UseJitter = true,
                ShouldHandle = args =>
                {
                    var retried = ShouldRetry(args.Outcome);
                    return ValueTask.FromResult(retried);
                },
                OnRetry = args =>
                {
                    args.Outcome.Result?.Dispose();
                    return default;
                },
            };
            builder.AddRetry(retry);
        }

        builder.AddTimeout(options.AttemptTimeout);

        return builder.Build();
    }

    /// <summary>
    /// Decides whether an attempt's outcome is a transient failure worth another attempt.
    /// </summary>
    /// <param name="outcome">The outcome of one attempt: its response or its exception.</param>
    /// <returns><see langword="true"/> when the attempt timed out or answered 408, 429 or a 5xx status.</returns>
    private static bool ShouldRetry(Outcome<HttpResponseMessage> outcome)
    {
        if (outcome.Exception is not null)
        {
            return outcome.Exception is TimeoutRejectedException;
        }

        if (outcome.Result is not { } response)
        {
            return false;
        }

        var status = (int)response.StatusCode;
        return response.StatusCode
                is HttpStatusCode.RequestTimeout
                    or HttpStatusCode.TooManyRequests
            || status is >= 500 and <= 599;
    }
}
