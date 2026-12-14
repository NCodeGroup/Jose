// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Discovery.Telemetry;

namespace NCode.Jose.Discovery.Tests.Telemetry;

/// <summary>
/// Provides unit tests for the <see cref="DiscoveryMetrics"/> class.
/// </summary>
public class DiscoveryMetricsTests
{
    #region StartFetch Tests

    [Fact]
    public void StartFetch_WhenNoMeterFactoryIsGiven_StillStartsTheSpan()
    {
        var metrics = new DiscoveryMetrics(meterFactory: null);
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        var measurement = metrics.StartFetch(DiscoveryMetrics.KeySetDocument);
        measurement.RecordSuccess();

        var span = spans.Single(spans.Parent, "ncode.jose.discovery.fetch");
        Assert.Equal("key_set", span.GetTagItem("ncode.jose.discovery.document"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public void StartFetch_WhenTheDocumentIsAStatusList_TagsTheSpanWithIt()
    {
        var metrics = new DiscoveryMetrics(meterFactory: null);
        using var spans = new SpanCapture(DiscoveryTelemetry.ActivitySourceName);

        var measurement = metrics.StartFetch(DiscoveryMetrics.StatusListDocument);
        measurement.RecordSuccess();

        var span = spans.Single(spans.Parent, "ncode.jose.discovery.fetch");
        Assert.Equal("status_list", span.GetTagItem("ncode.jose.discovery.document"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    #endregion
}
