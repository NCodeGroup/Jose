// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jose.Exceptions;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jose.Tests;

// Each test reads its own container's measurements, and the spans under a parent activity it starts (ADR-1635).
public class JoseSerializerTelemetryTests
{
    private const string ClaimText = "claim-text-8c2e";
    private const string KeyIdText = "kid-text-5d1f";
    private const string Payload = """{"sub":"claim-text-8c2e"}""";

    private sealed class SpanCapture : IDisposable
    {
        public SpanCapture()
        {
            Listener = new ActivityListener
            {
                ShouldListenTo = source => source.Name == JoseTelemetry.ActivitySourceName,
                Sample = (ref ActivityCreationOptions<ActivityContext> _) =>
                    ActivitySamplingResult.AllDataAndRecorded,
                ActivityStopped = Stopped.Enqueue,
            };
            ActivitySource.AddActivityListener(Listener);
            Parent = new Activity("NCode.Jose.Tests").Start();
        }

        private ConcurrentQueue<Activity> Stopped { get; } = new();

        private ActivityListener Listener { get; }

        private Activity Parent { get; }

        public Activity Single(string name) =>
            Assert.Single(Stopped, span =>
                span.ParentSpanId == Parent.SpanId && span.OperationName == name
            );

        public void Dispose()
        {
            Parent.Stop();
            Listener.Dispose();
        }
    }

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddMetrics();
        services.AddSecretsLibrary().AddJoseLibrary();
        return services.BuildServiceProvider();
    }

    private static MetricCollector<double> CreateCollector(
        IServiceProvider provider,
        string name
    ) => new(provider.GetRequiredService<IMeterFactory>(), JoseTelemetry.MeterName, name);

    private static IReadOnlyDictionary<string, object?> SingleTags(
        MetricCollector<double> collector
    ) => Assert.Single(collector.GetMeasurementSnapshot()).Tags;

    private static SecretKey CreateKey(IServiceProvider provider, byte fill) =>
        provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = KeyIdText },
                Enumerable.Repeat(fill, 32).ToArray()
            );

    private static JoseEncoder CreateSigner(IServiceProvider provider, SecretKey key)
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        var options = new JoseSigningOptions(new JoseSigningCredentials(key, hs256));
        return provider.GetRequiredService<IJoseSerializer>().CreateEncoder(options);
    }

    private static JoseEncoder CreateEncrypter(IServiceProvider provider, SecretKey key)
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetKeyManagementAlgorithm("dir", out var direct));
        Assert.True(algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm));
        var credentials = new JoseEncryptionCredentials(key, direct, a256Gcm);
        var options = new JoseEncryptionOptions(credentials);
        return provider.GetRequiredService<IJoseSerializer>().CreateEncoder(options);
    }

    #region EncodeAsync Tests

    [Fact]
    public async Task EncodeAsync_WhenAJwsIsSigned_RecordsTheSignDurationAndSpan()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider, "ncode.jose.sign.duration");
        var signer = CreateSigner(provider, CreateKey(provider, 1));
        using var spans = new SpanCapture();

        await signer.EncodeAsync(Payload, CancellationToken.None);

        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.sign");
        Assert.Equal("HS256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("HS256", span.GetTagItem("ncode.jose.algorithm"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task EncodeAsync_WhenAJweIsEncrypted_RecordsTheEncryptDurationAndSpan()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider, "ncode.jose.encrypt.duration");
        var encrypter = CreateEncrypter(provider, CreateKey(provider, 1));
        using var spans = new SpanCapture();

        await encrypter.EncodeAsync(Payload, CancellationToken.None);

        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.encrypt");
        Assert.Equal("dir", tags["ncode.jose.algorithm"]);
        Assert.Equal("A256GCM", tags["ncode.jose.encryption_algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("A256GCM", span.GetTagItem("ncode.jose.encryption_algorithm"));
    }

    [Fact]
    public async Task EncodeAsync_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider, "ncode.jose.encrypt.duration");
        var encrypter = CreateEncrypter(provider, CreateKey(provider, 1));
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await encrypter.EncodeAsync(Payload, cancellation.Token)
        );

        var tags = SingleTags(collector);
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
    }

    #endregion

    #region DecodeAsync Tests

    [Fact]
    public async Task DecodeAsync_WhenAJwsVerifies_RecordsTheVerifyDurationAndSpan()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateSigner(provider, key).EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        using var collector = CreateCollector(provider, "ncode.jose.verify.duration");
        using var spans = new SpanCapture();

        await serializer.DecodeAsync(token, key, CancellationToken.None);

        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.verify");
        Assert.Equal("HS256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityKind.Internal, span.Kind);
    }

    [Fact]
    public async Task DecodeAsync_WhenAJweDecrypts_RecordsTheDecryptDurationAndSpan()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateEncrypter(provider, key)
            .EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        using var collector = CreateCollector(provider, "ncode.jose.decrypt.duration");
        using var spans = new SpanCapture();

        await serializer.DecodeAsync(token, key, CancellationToken.None);

        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.decrypt");
        Assert.Equal("dir", tags["ncode.jose.algorithm"]);
        Assert.Equal("A256GCM", tags["ncode.jose.encryption_algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("dir", span.GetTagItem("ncode.jose.algorithm"));
    }

    [Fact]
    public async Task DecodeAsync_WhenTheSignatureFails_RecordsTheExceptionType()
    {
        await using var provider = CreateProvider();
        var signer = CreateSigner(provider, CreateKey(provider, 1));
        var token = await signer.EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        using var collector = CreateCollector(provider, "ncode.jose.verify.duration");
        using var spans = new SpanCapture();

        await Assert.ThrowsAsync<JoseIntegrityException>(async () =>
            await serializer.DecodeAsync(token, CreateKey(provider, 2), CancellationToken.None)
        );

        const string errorType = "NCode.Jose.Exceptions.JoseIntegrityException";
        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.verify");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(errorType, tags["error.type"]);
        Assert.Equal(errorType, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheDecryptionFails_RecordsTheExceptionType()
    {
        await using var provider = CreateProvider();
        var encrypter = CreateEncrypter(provider, CreateKey(provider, 1));
        var token = await encrypter.EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        using var collector = CreateCollector(provider, "ncode.jose.decrypt.duration");

        await Assert.ThrowsAsync<JoseEncryptionException>(async () =>
            await serializer.DecodeAsync(token, CreateKey(provider, 2), CancellationToken.None)
        );

        var tags = SingleTags(collector);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("NCode.Jose.Exceptions.JoseEncryptionException", tags["error.type"]);
    }

    #endregion
}
