// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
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

    private sealed class CancelingPayloadWriter(CancellationToken cancellationToken)
        : IBufferWriter<byte>
    {
        public void Advance(int count) { }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new byte[Math.Max(sizeHint, 1)];
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new byte[Math.Max(sizeHint, 1)];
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
        var options = new JoseSigningParameters(new JoseSigningCredentials(key, hs256));
        return provider.GetRequiredService<IJoseSerializer>().CreateEncoder(options);
    }

    private static JoseEncoder CreateEncrypter(IServiceProvider provider, SecretKey key)
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetKeyManagementAlgorithm("dir", out var direct));
        Assert.True(algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm));
        var credentials = new JoseEncryptionCredentials(key, direct, a256Gcm);
        var options = new JoseEncryptionParameters(credentials);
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
    }

    [Fact]
    public async Task EncodeAsync_WhenAJwsIsSigned_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider, "ncode.jose.sign.duration");
        var signer = CreateSigner(provider, CreateKey(provider, 1));

        await signer.EncodeAsync(Payload, CancellationToken.None);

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

    [Fact]
    public async Task EncodeAsync_WhenTheSigningFails_RecordsTheExceptionType()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider, "ncode.jose.sign.duration");
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        var signature = new JoseSignatureParameters(
            new JoseSigningCredentials(CreateKey(provider, 1), hs256)
        );
        // The compact serialization takes exactly one signature, so two fail the signing.
        var options = new JoseSigningParameters { Signatures = [signature, signature] };
        var signer = provider.GetRequiredService<IJoseSerializer>().CreateEncoder(options);
        using var spans = new SpanCapture();

        await Assert.ThrowsAsync<JoseException>(async () =>
            await signer.EncodeAsync(Payload, CancellationToken.None)
        );

        const string errorType = "NCode.Jose.Exceptions.JoseException";
        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.sign");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(errorType, tags["error.type"]);
        Assert.Equal(errorType, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task EncodeAsync_WhenTheBufferOverloadIsAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var provider = CreateProvider();
        var signer = CreateSigner(provider, CreateKey(provider, 1));
        using var spans = new SpanCapture();
        var callersActivity = Activity.Current;
        var tokenWriter = new ArrayBufferWriter<char>();
        ReadOnlyMemory<byte> payload = "{}"u8.ToArray();

        await signer.EncodeAsync(tokenWriter, payload, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task EncodeAsync_WhenNoMeterFactoryIsRegistered_StillStartsTheSpan()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary();
        await using var provider = services.BuildServiceProvider();
        var signer = CreateSigner(provider, CreateKey(provider, 1));
        using var spans = new SpanCapture();

        await signer.EncodeAsync(Payload, CancellationToken.None);

        var span = spans.Single("ncode.jose.sign");
        Assert.Equal("HS256", span.GetTagItem("ncode.jose.algorithm"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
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

    [Fact]
    public async Task DecodeAsync_WhenTheAlgorithmIsNotRegistered_RecordsOther()
    {
        await using var provider = CreateProvider();
        // {"alg":"XS999"}, {"sub":"alice"} and "signature", each in base64url
        const string token = "eyJhbGciOiJYUzk5OSJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl";
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        using var collector = CreateCollector(provider, "ncode.jose.verify.duration");

        await Assert.ThrowsAsync<JoseInvalidAlgorithmException>(async () =>
            await serializer.DecodeAsync(token, CreateKey(provider, 1), CancellationToken.None)
        );

        Assert.Equal("_OTHER", SingleTags(collector)["ncode.jose.algorithm"]);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateSigner(provider, key).EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var parsedToken = serializer.Parse(token);
        using var collector = CreateCollector(provider, "ncode.jose.verify.duration");
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        // A local key never observes the token, so the payload writer does, as a caller's own writer may.
        var payload = new CancelingPayloadWriter(cancellation.Token);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await serializer.DecodeAsync(parsedToken, key, payload, cancellation.Token)
        );

        var tags = SingleTags(collector);
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheTokenIsNullAndNothingListens_ReturnsAFaultedTask()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var key = CreateKey(provider, 1);
        var payload = new ArrayBufferWriter<byte>();

        var decoding = serializer.DecodeAsync(null!, key, payload, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<NullReferenceException>(() => decoding);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheTokenIsNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var provider = CreateProvider();
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var key = CreateKey(provider, 1);
        var payload = new ArrayBufferWriter<byte>();
        using var spans = new SpanCapture();

        var decoding = serializer.DecodeAsync(null!, key, payload, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<NullReferenceException>(() => decoding);
    }

    [Fact]
    public async Task DecodeAsync_WhenTheBufferOverloadIsAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateSigner(provider, key).EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var parsedToken = serializer.Parse(token);
        using var spans = new SpanCapture();
        var callersActivity = Activity.Current;
        var payload = new ArrayBufferWriter<byte>();

        await serializer.DecodeAsync(parsedToken, key, payload, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    #endregion

    #region VerifyJws Tests

    [Fact]
    public async Task VerifyJws_WhenTheSignatureVerifies_RecordsTheVerifyDurationAndSpan()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateSigner(provider, key).EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        using var collector = CreateCollector(provider, "ncode.jose.verify.duration");
        using var spans = new SpanCapture();

        serializer.VerifyJws(token, key, Payload.AsSpan());

        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.verify");
        Assert.Equal("HS256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public async Task VerifyJws_WhenTheSignatureFails_RecordsNoTokenClaimKeyOrMessageText()
    {
        await using var provider = CreateProvider();
        var signer = CreateSigner(provider, CreateKey(provider, 1));
        var token = await signer.EncodeAsync(Payload, CancellationToken.None);
        var serializer = provider.GetRequiredService<IJoseSerializer>();
        var otherKey = CreateKey(provider, 2);
        using var collector = CreateCollector(provider, "ncode.jose.verify.duration");
        using var spans = new SpanCapture();
        var keyId = serializer.Parse(token).Header.GetProperty("kid").GetString();
        Assert.Equal(KeyIdText, keyId);

        var exception = Assert.Throws<JoseIntegrityException>(() =>
            serializer.VerifyJws(token, otherKey, Payload.AsSpan())
        );

        var tags = SingleTags(collector);
        var span = spans.Single("ncode.jose.verify");
        List<string> recorded = [span.OperationName, span.StatusDescription ?? ""];
        recorded.AddRange(tags.Select(tag => $"{tag.Key}={tag.Value}"));
        recorded.AddRange(span.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"));
        string[] secrets = [KeyIdText, ClaimText, token, exception.Message];
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.DoesNotContain(recorded, text => secrets.Any(secret => text.Contains(secret)));
        Assert.Empty(span.Events);
    }

    #endregion
}
