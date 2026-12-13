// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Jose.Discovery.Telemetry;

/// <summary>
/// Holds the span and the clock of one fetch that started, and records its outcome when it ends. The default value
/// started nothing and records nothing.
/// </summary>
// See ADR-1637 decision 4 and ADR-1638 decision 3.
// Shaped as JwtOperationMeasurement in NCode.Jwt, tagged with the document instead of an algorithm. A fetch runs under
// no caller's token, so its outcome is never canceled.
internal readonly record struct DiscoveryFetchMeasurement
{
    /// <summary>
    /// Gets the duration histogram, or <see langword="null"/> when the host registers no meter factory.
    /// </summary>
    public Histogram<double>? Histogram { get; init; }

    /// <summary>
    /// Gets the span of the fetch, or <see langword="null"/> when no listener wants one.
    /// </summary>
    public Activity? Activity { get; init; }

    /// <summary>
    /// Gets the kind of document, or <see langword="null"/> for the default value.
    /// </summary>
    public string? Document { get; init; }

    /// <summary>
    /// Gets the timestamp, from <see cref="Stopwatch.GetTimestamp"/>, at which the fetch started.
    /// </summary>
    public long StartTimestamp { get; init; }

    /// <summary>
    /// Records a fetch that completed.
    /// </summary>
    public void RecordSuccess() => Record(DiscoveryMetrics.Success, errorType: null);

    /// <summary>
    /// Records a fetch that failed, with the failure's code when it is a <see cref="DiscoveryException"/>, and the
    /// exception's full type name otherwise.
    /// </summary>
    /// <param name="exception">The <see cref="Exception"/> that ended the fetch.</param>
    public void RecordFailure(Exception exception)
    {
        // A fetch that nothing listens to holds the default value, whose span and histogram are both null: this one
        // check returns before the exception's type name is read (ADR-1639), since Record would record nothing.
        if (Activity is null && Histogram is null)
            return;

        var errorType = exception is DiscoveryException failure
            ? failure.FailureCode
            : exception.GetType().FullName ?? DiscoveryMetrics.Other;
        Record(DiscoveryMetrics.Failure, errorType);
    }

    /// <summary>
    /// Ends the span and records the duration with the attributes of the operation.
    /// </summary>
    /// <param name="outcome">The outcome of the operation.</param>
    /// <param name="errorType">The failure's code or the exception's full type name, or <see langword="null"/> when
    /// the operation completed.</param>
    private void Record(string outcome, string? errorType)
    {
        var activity = Activity;
        if (activity is not null)
        {
            if (activity.IsAllDataRequested)
            {
                activity.SetTag(DiscoveryMetrics.OutcomeAttribute, outcome);
                if (errorType is not null)
                    activity.SetTag(DiscoveryMetrics.ErrorTypeAttribute, errorType);
            }

            if (errorType is not null)
                activity.SetStatus(ActivityStatusCode.Error);

            activity.Dispose();
        }

        var histogram = Histogram;
        if (histogram is not { Enabled: true })
            return;

        var tags = new TagList
        {
            { DiscoveryMetrics.DocumentAttribute, Document },
            { DiscoveryMetrics.OutcomeAttribute, outcome },
        };
        if (errorType is not null)
            tags.Add(DiscoveryMetrics.ErrorTypeAttribute, errorType);

        var elapsed = Stopwatch.GetElapsedTime(StartTimestamp);
        histogram.Record(elapsed.TotalSeconds, tags);
    }
}
