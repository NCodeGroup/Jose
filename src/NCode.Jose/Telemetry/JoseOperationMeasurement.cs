// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Jose.Telemetry;

/// <summary>
/// Holds the span and the clock of one operation that started, and records its outcome when it ends.
/// </summary>
// See ADR-1638.
internal readonly record struct JoseOperationMeasurement
{
    /// <summary>
    /// Gets the duration histogram, or <see langword="null"/> when the host registers no meter factory.
    /// </summary>
    public Histogram<double>? Histogram { get; init; }

    /// <summary>
    /// Gets the span of the operation, or <see langword="null"/> when no listener wants one.
    /// </summary>
    public Activity? Activity { get; init; }

    /// <summary>
    /// Gets the code of the algorithm, or <see cref="JoseMetrics.Other"/>.
    /// </summary>
    public required string Algorithm { get; init; }

    /// <summary>
    /// Gets the code of the content encryption algorithm, or <see langword="null"/> for a signing or a verification.
    /// </summary>
    public string? EncryptionAlgorithm { get; init; }

    /// <summary>
    /// Gets the timestamp, from <see cref="Stopwatch.GetTimestamp"/>, at which the operation started.
    /// </summary>
    public long StartTimestamp { get; init; }

    /// <summary>
    /// Records an operation that completed.
    /// </summary>
    public void RecordSuccess() => Record(JoseMetrics.Success, errorType: null);

    /// <summary>
    /// Records an operation that failed, or that its caller canceled.
    /// </summary>
    /// <param name="exception">The <see cref="Exception"/> that ended the operation.</param>
    /// <param name="cancellationToken">The <see cref="CancellationToken"/> of the operation.</param>
    public void RecordFailure(Exception exception, CancellationToken cancellationToken)
    {
        var canceled =
            exception is OperationCanceledException && cancellationToken.IsCancellationRequested;
        var outcome = canceled ? JoseMetrics.Canceled : JoseMetrics.Failure;
        var errorType = exception.GetType().FullName ?? JoseMetrics.Other;
        Record(outcome, errorType);
    }

    /// <summary>
    /// Ends the span and records the duration with the attributes of the operation.
    /// </summary>
    /// <param name="outcome">The outcome of the operation.</param>
    /// <param name="errorType">The full type name of the exception that failed the operation, or
    /// <see langword="null"/> when it completed.</param>
    private void Record(string outcome, string? errorType)
    {
        var activity = Activity;
        if (activity is not null)
        {
            if (activity.IsAllDataRequested)
            {
                activity.SetTag(JoseMetrics.OutcomeAttribute, outcome);
                if (errorType is not null)
                    activity.SetTag(JoseMetrics.ErrorTypeAttribute, errorType);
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
            { JoseMetrics.AlgorithmAttribute, Algorithm },
            { JoseMetrics.OutcomeAttribute, outcome },
        };
        if (EncryptionAlgorithm is not null)
            tags.Add(JoseMetrics.EncryptionAlgorithmAttribute, EncryptionAlgorithm);
        if (errorType is not null)
            tags.Add(JoseMetrics.ErrorTypeAttribute, errorType);

        var elapsed = Stopwatch.GetElapsedTime(StartTimestamp);
        histogram.Record(elapsed.TotalSeconds, tags);
    }
}
