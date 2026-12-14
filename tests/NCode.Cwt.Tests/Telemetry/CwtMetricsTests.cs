// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cwt.Telemetry;

namespace NCode.Cwt.Tests.Telemetry;

/// <summary>
/// Provides unit tests for the <see cref="CwtMetrics"/> class and the measurements it starts.
/// </summary>
public class CwtMetricsTests
{
    #region Start Tests

    [Fact]
    public void Start_WhenNoMeterFactoryIsGiven_StillStartsTheSpan()
    {
        var metrics = new CwtMetrics(meterFactory: null);
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);

        var measurement = metrics.Validate.Start("ES256");
        measurement.RecordSuccess();

        var span = spans.Single(spans.Parent, "ncode.cwt.validate");
        Assert.Equal("ES256", span.GetTagItem("ncode.cose.algorithm"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    #endregion
}
