// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Cose.Telemetry;

/// <summary>
/// Starts the measurement of one kind of operation: a COSE signing, message authentication, encryption,
/// verification or decryption.
/// </summary>
/// <param name="histogram">The duration histogram, or <see langword="null"/> when the host registers no meter
/// factory.</param>
/// <param name="spanName">The name of the span that each operation starts.</param>
// The other copy of this class is CwtOperationRecorder in the package NCode.Cwt.
// A change to one copy is made to both; CoseMetrics says why each package keeps its own.
internal sealed class CoseOperationRecorder(Histogram<double>? histogram, string spanName)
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
        Histogram is { Enabled: true } || CoseMetrics.ActivitySource.HasListeners();

    /// <summary>
    /// Starts the span and the clock of one operation.
    /// </summary>
    /// <param name="algorithm">The name of the algorithm, or <see cref="CoseMetrics.Other"/>.</param>
    /// <param name="messageType">The type of the message, or <see cref="CoseMetrics.Other"/>.</param>
    /// <returns>The <see cref="CoseOperationMeasurement"/> that records the outcome when the operation ends.</returns>
    public CoseOperationMeasurement Start(string algorithm, string messageType)
    {
        var activity = CoseMetrics.ActivitySource.StartActivity(SpanName, ActivityKind.Internal);
        if (activity is { IsAllDataRequested: true })
        {
            activity.SetTag(CoseMetrics.AlgorithmAttribute, algorithm);
            activity.SetTag(CoseMetrics.MessageTypeAttribute, messageType);
        }

        return new CoseOperationMeasurement
        {
            Histogram = Histogram,
            Activity = activity,
            Algorithm = algorithm,
            MessageType = messageType,
            StartTimestamp = Stopwatch.GetTimestamp(),
        };
    }
}
