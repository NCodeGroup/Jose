// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Jwt.SdJwt.Telemetry;

/// <summary>
/// Holds the span and the clock of one operation that started, and records its outcome when it ends.
/// </summary>
// See ADR-1637 decision 4 and ADR-1638 decision 3.
// The other copies of this type are JwtOperationMeasurement in the package NCode.Jwt and JoseOperationMeasurement in
// NCode.Jose, which adds the encryption algorithm; this copy adds RecordFailure. A change to one copy is made to each;
// SdJwtMetrics says why each package keeps its own.
internal readonly record struct SdJwtOperationMeasurement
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
    /// Gets the code of the algorithm, or <see cref="SdJwtMetrics.Other"/>.
    /// </summary>
    public required string Algorithm { get; init; }

    /// <summary>
    /// Gets the timestamp, from <see cref="Stopwatch.GetTimestamp"/>, at which the operation started.
    /// </summary>
    public long StartTimestamp { get; init; }

    /// <summary>
    /// Records an operation that completed.
    /// </summary>
    public void RecordSuccess() => Record(SdJwtMetrics.Success, errorType: null);

    /// <summary>
    /// Records an operation whose result reports a failure, by the failure's code.
    /// </summary>
    /// <param name="failureCode">The machine-readable code of the failure.</param>
    public void RecordFailure(string failureCode) => Record(SdJwtMetrics.Failure, failureCode);

    /// <summary>
    /// Records an operation that an exception ended, whether thrown or carried by its result: canceled with the
    /// exception's full type name when it is an <see cref="OperationCanceledException"/> after the caller's token is
    /// canceled, and otherwise failed with the failure's code, or the exception's full type name when it has none.
    /// </summary>
    /// <param name="exception">The <see cref="Exception"/> that ended the operation.</param>
    /// <param name="failureCode">The machine-readable code of the failure, or <see langword="null"/> when it has
    /// none.</param>
    /// <param name="cancellationToken">The caller's <see cref="CancellationToken"/>.</param>
    public void RecordException(
        Exception exception,
        string? failureCode,
        CancellationToken cancellationToken
    )
    {
        var typeName = exception.GetType().FullName ?? SdJwtMetrics.Other;
        if (exception is OperationCanceledException && cancellationToken.IsCancellationRequested)
        {
            Record(SdJwtMetrics.Canceled, typeName);
            return;
        }

        Record(SdJwtMetrics.Failure, failureCode ?? typeName);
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
                activity.SetTag(SdJwtMetrics.OutcomeAttribute, outcome);
                if (errorType is not null)
                    activity.SetTag(SdJwtMetrics.ErrorTypeAttribute, errorType);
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
            { SdJwtMetrics.AlgorithmAttribute, Algorithm },
            { SdJwtMetrics.OutcomeAttribute, outcome },
        };
        if (errorType is not null)
            tags.Add(SdJwtMetrics.ErrorTypeAttribute, errorType);

        var elapsed = Stopwatch.GetElapsedTime(StartTimestamp);
        histogram.Record(elapsed.TotalSeconds, tags);
    }
}
