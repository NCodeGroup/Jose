// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Cose.Telemetry;

namespace NCode.Cose.Tests.Telemetry;

/// <summary>
/// Provides unit tests for the <see cref="CoseMetrics"/> class and the measurements it starts.
/// </summary>
public class CoseMetricsTests
{
    #region Start Tests

    [Fact]
    public void Start_WhenNoMeterFactoryIsGiven_StillStartsTheSpan()
    {
        var metrics = new CoseMetrics(meterFactory: null);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var measurement = metrics.Sign.Start("ES256", CoseMetrics.Sign1MessageType);
        measurement.RecordSuccess();

        var span = spans.Single(spans.Parent, "ncode.cose.sign");
        Assert.Equal("ES256", span.GetTagItem("ncode.cose.algorithm"));
        Assert.Equal("sign1", span.GetTagItem("ncode.cose.message_type"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    #endregion

    #region RecordException Tests

    [Fact]
    public async Task RecordException_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var host = new CoseTestHost();
        var metrics = host.Services.GetRequiredService<CoseMetrics>();
        using var collector = new MetricCollector<double>(
            host.Services.GetRequiredService<IMeterFactory>(),
            CoseTelemetry.MeterName,
            "ncode.cose.sign.duration"
        );
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var measurement = metrics.Sign.Start("ES256", CoseMetrics.Sign1MessageType);
        measurement.RecordException(new OperationCanceledException(), failureCode: null, cts.Token);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
    }

    #endregion
}
