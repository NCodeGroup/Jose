// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Jose.Telemetry;

/// <summary>
/// Starts the measurement of one kind of operation: a signing, a verification, an encryption or a decryption.
/// </summary>
/// <param name="histogram">The duration histogram, or <see langword="null"/> when the host registers no meter
/// factory.</param>
/// <param name="spanName">The name of the span that each operation starts.</param>
internal sealed class JoseOperationRecorder(Histogram<double>? histogram, string spanName)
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
        Histogram is { Enabled: true } || JoseMetrics.ActivitySource.HasListeners();

    /// <summary>
    /// Starts the span and the clock of one operation.
    /// </summary>
    /// <param name="algorithm">The code of the algorithm, or <see cref="JoseMetrics.Other"/>.</param>
    /// <param name="encryptionAlgorithm">The code of the content encryption algorithm, or <see langword="null"/> for a
    /// signing or a verification.</param>
    /// <returns>The <see cref="JoseOperationMeasurement"/> that records the outcome when the operation ends.</returns>
    public JoseOperationMeasurement Start(string algorithm, string? encryptionAlgorithm)
    {
        var activity = JoseMetrics.ActivitySource.StartActivity(SpanName, ActivityKind.Internal);
        if (activity is { IsAllDataRequested: true })
        {
            activity.SetTag(JoseMetrics.AlgorithmAttribute, algorithm);
            if (encryptionAlgorithm is not null)
                activity.SetTag(JoseMetrics.EncryptionAlgorithmAttribute, encryptionAlgorithm);
        }

        return new JoseOperationMeasurement
        {
            Histogram = Histogram,
            Activity = activity,
            Algorithm = algorithm,
            EncryptionAlgorithm = encryptionAlgorithm,
            StartTimestamp = Stopwatch.GetTimestamp(),
        };
    }
}
