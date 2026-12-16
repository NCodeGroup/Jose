// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Site.Guides;

public class CollectMetricsAndTracesSamples
{
    [Fact]
    public async Task SiteTelemetryServicesSample_Runs()
    {
        // begin-snippet: SiteTelemetryServices
        var services = new ServiceCollection();
        services.AddMetrics();
        services.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = services.BuildServiceProvider();
        // end-snippet

        Assert.NotNull(provider.GetService<IMeterFactory>());
    }

    [Fact]
    public async Task SiteTelemetryListenSample_Runs()
    {
        var services = new ServiceCollection();
        services.AddMetrics();
        services.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = services.BuildServiceProvider();

        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var keyFactory = provider.GetRequiredService<ISecretKeyFactory>();
        var algorithms = provider
            .GetRequiredService<IAlgorithmCollectionProvider>()
            .Collection;

        var keyBytes = RandomNumberGenerator.GetBytes(32);
        var key = keyFactory.CreateSymmetric(
            new KeyMetadata { KeyId = "hmac-1" },
            keyBytes
        );
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));

        var encoder = serializer.CreateEncoder(
            new JoseSigningParameters(new JoseSigningCredentials(key, hs256))
        );

        // begin-snippet: SiteTelemetryListen
        var durations = new ConcurrentQueue<(string Instrument, double Seconds)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == JoseTelemetry.MeterName)
                meterListener.EnableMeasurementEvents(instrument);
        };
        listener.SetMeasurementEventCallback<double>(
            (instrument, seconds, _, _) => durations.Enqueue((instrument.Name, seconds))
        );
        listener.Start();

        await encoder.EncodeAsync("""{"sub":"alice"}""", CancellationToken.None);
        // end-snippet

        Assert.Contains(durations, duration =>
            duration.Instrument == "ncode.jose.sign.duration"
        );
    }
}
