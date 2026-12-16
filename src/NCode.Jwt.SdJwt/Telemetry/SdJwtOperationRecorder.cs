// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Jwt.SdJwt.Telemetry;

/// <summary>
/// Starts the measurement of one kind of operation: an SD-JWT issuance, presentation or verification.
/// </summary>
/// <param name="histogram">The duration histogram, or <see langword="null"/> when the host registers no meter
/// factory.</param>
/// <param name="spanName">The name of the span that each operation starts.</param>
// The other copy of this class is JwtOperationRecorder in the package NCode.Jwt.
// A change to one copy is made to both; SdJwtMetrics says why each package keeps its own.
internal sealed class SdJwtOperationRecorder(Histogram<double>? histogram, string spanName)
{
    /// <summary>
    /// Gets the duration histogram, or <see langword="null"/> when the host registers no meter factory.
    /// </summary>
    private Histogram<double>? Histogram { get; } = histogram;

    /// <summary>
    /// Gets the name of the span that each operation starts.
    /// </summary>
    private string SpanName { get; } = spanName;

    /// <summary>
    /// Gets a value indicating whether the histogram of this kind of operation is enabled, or any listener is
    /// attached to the activity source that every kind of operation shares.
    /// </summary>
    public bool IsEnabled =>
        Histogram is { Enabled: true } || SdJwtMetrics.ActivitySource.HasListeners();

    /// <summary>
    /// Starts the span and the clock of one operation.
    /// </summary>
    /// <param name="algorithm">The name of the algorithm, or <see cref="SdJwtMetrics.Other"/>.</param>
    /// <returns>The <see cref="SdJwtOperationMeasurement"/> that records the outcome when the operation ends.</returns>
    public SdJwtOperationMeasurement Start(string algorithm)
    {
        var activity = SdJwtMetrics.ActivitySource.StartActivity(SpanName, ActivityKind.Internal);
        if (activity is { IsAllDataRequested: true })
            activity.SetTag(SdJwtMetrics.AlgorithmAttribute, algorithm);

        return new SdJwtOperationMeasurement
        {
            Histogram = Histogram,
            Activity = activity,
            Algorithm = algorithm,
            StartTimestamp = Stopwatch.GetTimestamp(),
        };
    }
}
