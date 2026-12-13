// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Telemetry;

namespace NCode.Jose.Benchmarks;

/// <summary>
/// Measures one operation's recording through <see cref="JoseMetrics"/> with a meter from the host's factory and no
/// listener.
/// </summary>
[MemoryDiagnoser]
public class JoseMetricsBenchmarks
{
    /// <summary>
    /// Initializes a new instance of the <see cref="JoseMetricsBenchmarks"/> class.
    /// </summary>
    public JoseMetricsBenchmarks()
    {
        var services = new ServiceCollection();
        services.AddMetrics();
        var provider = services.BuildServiceProvider();
        var meterFactory = provider.GetRequiredService<IMeterFactory>();
        Metrics = new JoseMetrics(meterFactory);
    }

    /// <summary>
    /// Gets the metrics whose signing recorder each benchmark uses.
    /// </summary>
    private JoseMetrics Metrics { get; }

    /// <summary>
    /// Asks whether anything listens to a signing, the one check an operation makes.
    /// </summary>
    /// <returns><see langword="true"/> when anything listens to a signing; otherwise, <see langword="false"/>.</returns>
    [Benchmark]
    public bool CheckSign() => Metrics.Sign.IsEnabled;

    /// <summary>
    /// Starts and completes the measurement of a signing.
    /// </summary>
    [Benchmark]
    public void RecordSign()
    {
        var measurement = Metrics.Sign.Start("HS256", encryptionAlgorithm: null);
        measurement.RecordSuccess();
    }
}
