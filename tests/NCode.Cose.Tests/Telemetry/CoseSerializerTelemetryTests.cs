// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using Moq;
using NCode.Buffers;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Cose.Tests.Telemetry;

// Each test reads its own container's measurements, and the spans under a parent activity it starts (ADR-1635).
public class CoseSerializerTelemetryTests : IDisposable
{
    private const string KeyIdText = "kid-text-3a9e";
    private const string ContentText = "This is the content.";

    /// <summary>
    /// The name of the meter, as ADR-1636 decision 1 gives it.
    /// </summary>
    private const string MeterName = "NCode.Cose";

    private static byte[] Content { get; } = CoseTestKeys.Hex(CoseTestKeys.Content);

    /// <summary>
    /// Gets the repository of the strict mocks, which each test verifies when it is disposed.
    /// </summary>
    private MockRepository Mocks { get; } = new(MockBehavior.Strict);

    /// <inheritdoc />
    public void Dispose()
    {
        Mocks.Verify();
    }

    /// <summary>
    /// Collects the measurements of the named duration histogram in the host's container.
    /// </summary>
    /// <param name="host">The host that owns the meter factory.</param>
    /// <param name="name">The name of the instrument.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<double> CreateCollector(CoseTestHost host, string name) =>
        new(host.Services.GetRequiredService<IMeterFactory>(), MeterName, name);

    /// <summary>
    /// Creates a P-256 key with the identifier <see cref="KeyIdText"/>.
    /// </summary>
    /// <param name="host">The host that holds the key factory.</param>
    /// <param name="x">The hexadecimal X coordinate.</param>
    /// <param name="y">The hexadecimal Y coordinate.</param>
    /// <param name="d">The hexadecimal private value, or <see langword="null"/> for a public key.</param>
    /// <returns>The key.</returns>
    private static SecretKey CreateEcKey(CoseTestHost host, string x, string y, string? d) =>
        CoseTestKeys.CreateEcP256(host.KeyFactory, x, y, d, KeyIdText);

    /// <summary>
    /// Creates a symmetric key with the identifier <see cref="KeyIdText"/>.
    /// </summary>
    /// <param name="host">The host that holds the key factory.</param>
    /// <param name="hex">The hexadecimal key bytes.</param>
    /// <returns>The key.</returns>
    private static SecretKey CreateSymmetricKey(CoseTestHost host, string hex) =>
        CoseTestKeys.CreateSymmetric(host.KeyFactory, hex, KeyIdText);

    /// <summary>
    /// Signs the content as an <c>ES256</c> <c>COSE_Sign1</c> message.
    /// </summary>
    /// <param name="host">The host that holds the serializer.</param>
    /// <param name="cancellationToken">The token that cancels the signing.</param>
    /// <returns>The task whose result is the encoded message.</returns>
    private static async ValueTask<byte[]> SignAsync(
        CoseTestHost host,
        CancellationToken cancellationToken
    )
    {
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        return await host.Serializer.EncodeSign1Async(
            Content,
            new CoseCredentials(key, CoseAlgorithms.Es256),
            new CoseEncodingParameters(),
            cancellationToken
        );
    }

    // A key the process holds signs synchronously and never reads the token (SignatureAlgorithm.SignAsync), so only
    // a key that a key management service holds can end a signing as canceled.
    /// <summary>
    /// Creates a P-256 key with the identifier <see cref="KeyIdText"/> that a key management service holds, and whose
    /// service fails a signing for the given token with an <see cref="OperationCanceledException"/>, as a service that
    /// observes a canceled token does.
    /// </summary>
    /// <param name="host">The host that holds the key factory.</param>
    /// <param name="cancellationToken">The token the service expects.</param>
    /// <returns>The key.</returns>
    private SecretKey CreateCancelingRemoteKey(
        CoseTestHost host,
        CancellationToken cancellationToken
    )
    {
        var signer = Mocks.Create<IRemoteKeySigner>();
        signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    cancellationToken
                )
            )
            .ThrowsAsync(new OperationCanceledException(cancellationToken))
            .Verifiable();
        var binding = new RemoteKeyBinding
        {
            Services = RemoteKeyServices.Create(
                RemoteKeyProviderNames.AwsKms,
                isDescribed: true,
                [new(typeof(IRemoteKeySigner), signer.Object)]
            ),
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "remote-key-1"),
            Algorithm = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "ES256",
                SecretType = "ecc",
                KeySizeBits = 256,
                Curve = "P-256",
                KeySpec = "ECC_NIST_P256",
                SigningAlgorithm = "ECDSA_SHA_256",
                DigestAlgorithm = HashAlgorithmName.SHA256,
                IsDerEncodedSignature = true,
            },
        };
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = ecdsa.ExportSubjectPublicKeyInfo();
        var metadata = new KeyMetadata { KeyId = KeyIdText };
        return host.KeyFactory.CreateEccRemote(metadata, publicKey, binding);
    }

    /// <summary>
    /// Creates the policy that accepts an <c>ES256</c> message verified by the given public key.
    /// </summary>
    /// <param name="host">The host that holds the key factory.</param>
    /// <param name="x">The hexadecimal X coordinate.</param>
    /// <param name="y">The hexadecimal Y coordinate.</param>
    /// <returns>The parameters.</returns>
    private static CoseVerificationParameters CreateVerification(
        CoseTestHost host,
        string x,
        string y
    ) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [CreateEcKey(host, x, y, d: null)],
        };

    /// <summary>
    /// Encrypts the content as an <c>A128GCM</c> <c>COSE_Encrypt0</c> message.
    /// </summary>
    /// <param name="host">The host that holds the serializer.</param>
    /// <returns>The encoded message.</returns>
    private static byte[] Encrypt(CoseTestHost host) =>
        host.Serializer.EncodeEncrypt0(
            Content,
            new CoseCredentials(
                CreateSymmetricKey(host, CoseTestKeys.AesKey),
                CoseAlgorithms.A128Gcm
            ),
            new CoseEncodingParameters()
        );

    /// <summary>
    /// Creates the policy that accepts an <c>A128GCM</c> message decrypted by the given key.
    /// </summary>
    /// <param name="host">The host that holds the key factory.</param>
    /// <param name="hex">The hexadecimal key bytes.</param>
    /// <returns>The parameters.</returns>
    private static CoseDecryptionParameters CreateDecryption(CoseTestHost host, string hex) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.A128Gcm],
            Keys = [CreateSymmetricKey(host, hex)],
        };

    #region EncodeSign1Async Tests

    [Fact]
    public async Task EncodeSign1Async_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await SignAsync(host, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task EncodeSign1Async_WhenTheCredentialsAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var signing = host
            .Serializer.EncodeSign1Async(
                Content,
                null!,
                new CoseEncodingParameters(),
                CancellationToken.None
            )
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => signing);
    }

    [Fact]
    public async Task EncodeSign1Async_WhenTheCredentialsAreNull_RecordsTheExceptionType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.sign.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var signing = host
            .Serializer.EncodeSign1Async(
                Content,
                null!,
                new CoseEncodingParameters(),
                CancellationToken.None
            )
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => signing);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.sign");
        Assert.Equal("_OTHER", tags["ncode.cose.algorithm"]);
        Assert.Equal("sign1", tags["ncode.cose.message_type"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentNullException", tags["error.type"]);
        Assert.Equal("System.ArgumentNullException", span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
    }

    [Fact]
    public async Task EncodeSign1Async_WhenAMessageIsSigned_RecordsTheSignDurationAndSpan()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.sign.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        await SignAsync(host, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.sign");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("sign1", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("ES256", span.GetTagItem("ncode.cose.algorithm"));
        Assert.Equal("sign1", span.GetTagItem("ncode.cose.message_type"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public async Task EncodeSign1Async_WhenAMessageIsSigned_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.sign.duration");

        await SignAsync(host, CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task EncodeSign1Async_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.sign.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();
        var key = CreateCancelingRemoteKey(host, canceled.Token);

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            host
                .Serializer.EncodeSign1Async(
                    Content,
                    new CoseCredentials(key, CoseAlgorithms.Es256),
                    new CoseEncodingParameters(),
                    canceled.Token
                )
                .AsTask()
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.sign");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
        Assert.Equal("canceled", span.GetTagItem("ncode.jose.outcome"));
        Assert.Equal("System.OperationCanceledException", span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    #endregion

    #region EncodeSignAsync Tests

    [Fact]
    public async Task EncodeSignAsync_WhenAMessageIsSigned_RecordsTheFirstSignersAlgorithm()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.sign.duration");
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var signer = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256));

        await host.Serializer.EncodeSignAsync(
            Content,
            [signer],
            new CoseEncodingParameters(),
            CancellationToken.None
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("sign", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    [Fact]
    public async Task EncodeSignAsync_WhenThereIsNoSigner_RecordsTheExceptionType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.sign.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var signing = host
            .Serializer.EncodeSignAsync(
                Content,
                [],
                new CoseEncodingParameters(),
                CancellationToken.None
            )
            .AsTask();

        await Assert.ThrowsAsync<ArgumentException>(() => signing);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.sign");
        Assert.Equal("_OTHER", tags["ncode.cose.algorithm"]);
        Assert.Equal("sign", tags["ncode.cose.message_type"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    #endregion

    #region EncodeMac0 Tests

    [Fact]
    public async Task EncodeMac0_WhenASpanListens_LeavesTheCallersActivityCurrent()
    {
        await using var host = new CoseTestHost();
        var key = CreateSymmetricKey(host, CoseTestKeys.HmacKey);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        host.Serializer.EncodeMac0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.HmacSha256),
            new CoseEncodingParameters()
        );

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task EncodeMac0_WhenTheCredentialsAreNullAndASpanListens_ThrowsArgumentNullException()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        Assert.Throws<ArgumentNullException>(() =>
            host.Serializer.EncodeMac0(Content, null!, new CoseEncodingParameters())
        );
    }

    [Fact]
    public async Task EncodeMac0_WhenAMessageIsAuthenticated_RecordsTheMacDurationAndSpan()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.mac.duration");
        var key = CreateSymmetricKey(host, CoseTestKeys.HmacKey);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        host.Serializer.EncodeMac0(
            Content,
            new CoseCredentials(key, CoseAlgorithms.HmacSha256),
            new CoseEncodingParameters()
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.mac");
        Assert.Equal("HMAC 256/256", tags["ncode.cose.algorithm"]);
        Assert.Equal("mac0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("mac0", span.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task EncodeMac0_WhenTheKeyIsTooShort_RecordsTheExceptionType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.mac.duration");
        var key = CreateSymmetricKey(host, CoseTestKeys.AesKey);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        Assert.Throws<ArgumentException>(() =>
            host.Serializer.EncodeMac0(
                Content,
                new CoseCredentials(key, CoseAlgorithms.HmacSha256),
                new CoseEncodingParameters()
            )
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.mac");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
    }

    #endregion

    #region EncodeMac Tests

    [Fact]
    public async Task EncodeMac_WhenAMessageIsAuthenticated_RecordsTheContentAlgorithm()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.mac.duration");
        var key = CreateSymmetricKey(host, CoseTestKeys.HmacKey);
        var recipient = new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.Direct));

        host.Serializer.EncodeMac(
            Content,
            new CoseRecipients(CoseAlgorithms.HmacSha256, [recipient]),
            new CoseEncodingParameters()
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("HMAC 256/256", tags["ncode.cose.algorithm"]);
        Assert.Equal("mac", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    #endregion

    #region EncodeEncrypt0 Tests

    [Fact]
    public async Task EncodeEncrypt0_WhenAMessageIsEncrypted_RecordsTheEncryptDurationAndSpan()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.encrypt.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        Encrypt(host);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.encrypt");
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("encrypt0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("A128GCM", span.GetTagItem("ncode.cose.algorithm"));
    }

    [Fact]
    public async Task EncodeEncrypt0_WhenTheCredentialsAreNull_RecordsTheExceptionType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.encrypt.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        Assert.Throws<ArgumentNullException>(() =>
            host.Serializer.EncodeEncrypt0(Content, null!, new CoseEncodingParameters())
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.encrypt");
        Assert.Equal("_OTHER", tags["ncode.cose.algorithm"]);
        Assert.Equal("encrypt0", tags["ncode.cose.message_type"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentNullException", tags["error.type"]);
        Assert.Equal("System.ArgumentNullException", span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
    }

    #endregion

    #region EncodeEncrypt Tests

    [Fact]
    public async Task EncodeEncrypt_WhenAMessageIsEncrypted_RecordsTheContentAlgorithm()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.encrypt.duration");
        var key = CreateSymmetricKey(host, CoseTestKeys.AesKey);
        var recipient = new CoseRecipient(new CoseCredentials(key, CoseAlgorithms.Direct));

        host.Serializer.EncodeEncrypt(
            Content,
            new CoseRecipients(CoseAlgorithms.A128Gcm, [recipient]),
            new CoseEncodingParameters()
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("encrypt", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    #endregion

    #region Verify Tests

    [Fact]
    public async Task Verify_WhenTheSignatureFails_LeavesTheCallersActivityCurrent()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, CancellationToken.None);
        var parameters = CreateVerification(host, CoseTestKeys.CwtX, CoseTestKeys.CwtY);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        Assert.Throws<CoseException>(() => host.Serializer.Verify(message, parameters));

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task Verify_WhenTheParametersAreNullAndASpanListens_ThrowsArgumentNullException()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        Assert.Throws<ArgumentNullException>(() => host.Serializer.Verify(Content, null!));
    }

    [Fact]
    public async Task Verify_WhenTheSignatureVerifies_RecordsTheVerifyDurationAndSpan()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cose.verify.duration");
        var parameters = CreateVerification(host, CoseTestKeys.EcP256X, CoseTestKeys.EcP256Y);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        host.Serializer.Verify(message, parameters);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.verify");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("sign1", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("sign1", span.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task Verify_WhenTheSignatureFails_RecordsTheFailureCode()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cose.verify.duration");
        var parameters = CreateVerification(host, CoseTestKeys.CwtX, CoseTestKeys.CwtY);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(message, parameters)
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.verify");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(exception.FailureCode, tags["error.type"]);
        Assert.Equal(exception.FailureCode, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task Verify_WhenTheCertificateChainIsUntrusted_RecordsItsFailureCode()
    {
        using var certificates = new CoseTestCertificates();
        await using var host = new CoseTestHost();
        var key = certificates.CreateSigningKey(host.KeyFactory, certificates.Leaf);
        var message = await host.Serializer.EncodeSign1Async(
            Content,
            new CoseCredentials(key, CoseAlgorithms.Es256),
            new CoseEncodingParameters
            {
                CertificateHeaders = CoseCertificateHeaders.ProtectedChain,
            },
            CancellationToken.None
        );
        var policy = certificates.CreatePolicy();
        policy.CustomTrustStore.Clear();
        policy.CustomTrustStore.Add(certificates.SelfIssuedLeaf);
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            Keys = [],
            CertificateChainPolicy = policy,
        };
        using var collector = CreateCollector(host, "ncode.cose.verify.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(message, parameters)
        );

        Assert.Equal(CoseFailureCodes.UntrustedCertificate, exception.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.verify");
        Assert.Equal("untrusted_certificate", tags["error.type"]);
        Assert.Equal("untrusted_certificate", span.GetTagItem("error.type"));
    }

    [Fact]
    public async Task Verify_WhenTheSignatureFails_RecordsNoMessageKeyOrExceptionText()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cose.verify.duration");
        var parameters = CreateVerification(host, CoseTestKeys.CwtX, CoseTestKeys.CwtY);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(message, parameters)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.verify");
        List<string> recorded = [span.OperationName, span.StatusDescription ?? ""];
        recorded.AddRange(tags.Select(tag => $"{tag.Key}={tag.Value}"));
        recorded.AddRange(span.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"));
        var messageText = BinaryTextEncoding.EncodeToString(message, BinaryTextFormat.HexUpper);
        string[] secrets = [KeyIdText, ContentText, messageText, exception.Message];
        Assert.DoesNotContain(recorded, text => secrets.Any(secret => text.Contains(secret)));
        Assert.Empty(span.Events);
    }

    [Fact]
    public async Task Verify_WhenTheMessageIsNotCose_RecordsOther()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.verify.duration");
        var parameters = CreateVerification(host, CoseTestKeys.EcP256X, CoseTestKeys.EcP256Y);

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Verify(new byte[] { 0xA0 }, parameters)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("_OTHER", tags["ncode.cose.algorithm"]);
        Assert.Equal("_OTHER", tags["ncode.cose.message_type"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(exception.FailureCode, tags["error.type"]);
    }

    #endregion

    #region VerifyAsync Tests

    [Fact]
    public async Task VerifyAsync_WhenTheSignatureVerifies_RecordsTheVerifyDurationAndSpan()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cose.verify.duration");
        var parameters = CreateVerification(host, CoseTestKeys.EcP256X, CoseTestKeys.EcP256Y);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        await host.Serializer.VerifyAsync(message, parameters, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.verify");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("sign1", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("sign1", span.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task VerifyAsync_WhenTheSignatureFails_RecordsTheFailureCode()
    {
        await using var host = new CoseTestHost();
        var message = await SignAsync(host, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cose.verify.duration");
        var parameters = CreateVerification(host, CoseTestKeys.CwtX, CoseTestKeys.CwtY);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var exception = await Assert.ThrowsAsync<CoseException>(async () =>
            await host.Serializer.VerifyAsync(message, parameters, CancellationToken.None)
        );

        Assert.Equal(CoseFailureCodes.InvalidSignature, exception.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.verify");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(exception.FailureCode, tags["error.type"]);
        Assert.Equal(exception.FailureCode, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    #endregion

    #region Decrypt Tests

    [Fact]
    public async Task Decrypt_WhenTheMessageDecrypts_RecordsTheDecryptDurationAndSpan()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, CoseTestKeys.AesKey);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        host.Serializer.Decrypt(message, parameters);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.decrypt");
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("encrypt0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("encrypt0", span.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task Decrypt_WhenTheKeyIsWrong_RecordsTheFailureCode()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, "000102030405060708090A0B0C0D0E0F");

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(message, parameters)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(exception.FailureCode, tags["error.type"]);
    }

    [Fact]
    public async Task Decrypt_WhenTheMessageDecryptsIntoAWriter_RecordsTheDecryptDuration()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, CoseTestKeys.AesKey);
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var plaintext = buffer;

        host.Serializer.Decrypt(message, parameters, ref plaintext);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("encrypt0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    [Fact]
    public async Task Decrypt_IntoAWriterWhenTheKeyIsWrong_RecordsTheFailureCode()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, "000102030405060708090A0B0C0D0E0F");
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        var plaintext = buffer;

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.Decrypt(message, parameters, ref plaintext)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(exception.FailureCode, tags["error.type"]);
    }

    #endregion

    #region DecryptAsync Tests

    [Fact]
    public async Task DecryptAsync_WhenTheMessageDecrypts_RecordsTheDecryptDurationAndSpan()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, CoseTestKeys.AesKey);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        await host.Serializer.DecryptAsync(message, parameters, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.decrypt");
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("encrypt0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("encrypt0", span.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task DecryptAsync_WhenTheKeyIsWrong_RecordsTheFailureCode()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, "000102030405060708090A0B0C0D0E0F");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var exception = await Assert.ThrowsAsync<CoseException>(() =>
            host.Serializer.DecryptAsync(message, parameters, CancellationToken.None).AsTask()
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.decrypt");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(exception.FailureCode, tags["error.type"]);
        Assert.Equal(exception.FailureCode, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task DecryptAsync_WhenTheMessageDecryptsIntoAWriter_RecordsTheDecryptDuration()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, CoseTestKeys.AesKey);
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);

        await host.Serializer.DecryptAsync(message, parameters, buffer, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    [Fact]
    public async Task DecryptAsync_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var host = new CoseTestHost();
        var message = Encrypt(host);
        using var collector = CreateCollector(host, "ncode.cose.decrypt.duration");
        var parameters = CreateDecryption(host, CoseTestKeys.AesKey);
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            host.Serializer.DecryptAsync(message, parameters, canceled.Token).AsTask()
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.decrypt");
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("canceled", span.GetTagItem("ncode.jose.outcome"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    #endregion

    #region CountersignAsync Tests

    [Fact]
    public async Task CountersignAsync_WhenAMessageIsCountersigned_RecordsItsAlgorithmAndType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.countersign.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256));

        await host.Serializer.CountersignAsync(
            CoseTestKeys.Hex(CoseVectors.V7Mac0),
            countersigner,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.countersign");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("mac0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("ES256", span.GetTagItem("ncode.cose.algorithm"));
    }

    [Fact]
    public async Task CountersignAsync_WhenAMessageIsCountersigned_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.countersign.duration");
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256));

        await host.Serializer.CountersignAsync(
            CoseTestKeys.Hex(CoseVectors.V7Mac0),
            countersigner,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task CountersignAsync_WhenTheTargetIsMissing_RecordsTheExceptionType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.countersign.duration");
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256));
        var options = new CoseCountersigningParameters
        {
            Target = CoseCountersignatureTarget.Signature(0),
        };

        var exception = await Assert.ThrowsAsync<ArgumentException>(() =>
            host
                .Serializer.CountersignAsync(
                    CoseTestKeys.Hex(CoseVectors.V7Mac0),
                    countersigner,
                    options,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Equal("parameters", exception.ParamName);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
    }

    [Fact]
    public async Task CountersignAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256));

        await host.Serializer.CountersignAsync(
            CoseTestKeys.Hex(CoseVectors.V7Mac0),
            countersigner,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task CountersignAsync_WhenTheCountersignerIsNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var countersigning = host
            .Serializer.CountersignAsync(
                CoseTestKeys.Hex(CoseVectors.V7Mac0),
                null!,
                new CoseCountersigningParameters(),
                CancellationToken.None
            )
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => countersigning);
    }

    [Fact]
    public async Task CountersignAbbreviatedAsync_WhenTheCredentialsAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        var countersigning = host
            .Serializer.CountersignAbbreviatedAsync(
                CoseTestKeys.Hex(CoseVectors.V7Mac0),
                null!,
                new CoseCountersigningParameters(),
                CancellationToken.None
            )
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => countersigning);
    }

    [Fact]
    public async Task CountersignAbbreviatedAsync_WhenAMessageIsCountersigned_RecordsItsAlgorithmAndType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.countersign.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );

        await host.Serializer.CountersignAbbreviatedAsync(
            CoseTestKeys.Hex(CoseVectors.V7Mac0),
            new CoseCredentials(key, CoseAlgorithms.Es256),
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.countersign");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("mac0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("mac0", span.GetTagItem("ncode.cose.message_type"));
    }

    #endregion

    #region VerifyCountersignatures Tests

    [Fact]
    public async Task VerifyCountersignatures_WhenACountersignatureFails_RecordsSuccess()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.verify_countersignatures.duration");
        var key = CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [key],
        };

        var results = host.Serializer.VerifyCountersignatures(
            CoseTestKeys.Hex(CoseVectors.CountersignedMac0Twice),
            parameters
        );

        Assert.False(results[1].IsVerified);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("HMAC 256/256", tags["ncode.cose.algorithm"]);
        Assert.Equal("mac0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    [Fact]
    public async Task VerifyCountersignatures_WhenAMessageIsVerified_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.verify_countersignatures.duration");
        var key = CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [key],
        };

        host.Serializer.VerifyCountersignatures(
            CoseTestKeys.Hex(CoseVectors.CountersignedMac0),
            parameters
        );

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task VerifyCountersignatures_WhenASpanListens_LeavesTheCallersActivityCurrent()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;
        var key = CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [key],
        };

        host.Serializer.VerifyCountersignatures(
            CoseTestKeys.Hex(CoseVectors.CountersignedMac0),
            parameters
        );

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task VerifyCountersignatures_WhenTheParametersAreNullAndASpanListens_ThrowsArgumentNullException()
    {
        await using var host = new CoseTestHost();
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);

        Assert.Throws<ArgumentNullException>(() =>
            host.Serializer.VerifyCountersignatures(Content, null!)
        );
    }

    [Fact]
    public async Task VerifyCountersignatures_WhenTheMaximumIsExceeded_RecordsTheFailureCode()
    {
        await using var host = new CoseTestHost(options => options.MaxCountersignatures = 1);
        using var collector = CreateCollector(host, "ncode.cose.verify_countersignatures.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var key = CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [key],
        };

        var exception = Assert.Throws<CoseException>(() =>
            host.Serializer.VerifyCountersignatures(
                CoseTestKeys.Hex(CoseVectors.CountersignedMac0Twice),
                parameters
            )
        );

        Assert.Equal(CoseFailureCodes.LimitExceeded, exception.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.verify_countersignatures");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("limit_exceeded", tags["error.type"]);
        Assert.Equal("limit_exceeded", span.GetTagItem("error.type"));
    }

    #endregion

    #region CountersignStandaloneAsync Tests

    [Fact]
    public async Task CountersignStandaloneAsync_WhenAMessageIsCountersigned_RecordsTheCountersignDuration()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.countersign.duration");
        using var spans = new SpanCapture(CoseTelemetry.ActivitySourceName);
        var key = CreateEcKey(
            host,
            CoseTestKeys.EcP256X,
            CoseTestKeys.EcP256Y,
            CoseTestKeys.EcP256D
        );
        var countersigner = new CoseSigner(new CoseCredentials(key, CoseAlgorithms.Es256));

        await host.Serializer.CountersignStandaloneAsync(
            CoseTestKeys.Hex(CoseVectors.V7Mac0),
            countersigner,
            new CoseCountersigningParameters(),
            CancellationToken.None
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cose.countersign");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("mac0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("ES256", span.GetTagItem("ncode.cose.algorithm"));
    }

    #endregion

    #region VerifyStandaloneCountersignature Tests

    [Fact]
    public async Task VerifyStandaloneCountersignature_WhenTheCountersignatureFails_RecordsSuccess()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.verify_countersignatures.duration");
        var key = CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [key],
        };

        var result = host.Serializer.VerifyStandaloneCountersignature(
            CoseTestKeys.Hex(CoseVectors.V7Mac0),
            CoseTestKeys.Hex(CoseVectors.StandaloneEncrypt0Countersignature),
            CoseCountersignatureTarget.Message,
            parameters
        );

        Assert.False(result.IsVerified);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("HMAC 256/256", tags["ncode.cose.algorithm"]);
        Assert.Equal("mac0", tags["ncode.cose.message_type"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    [Fact]
    public async Task VerifyStandaloneCountersignature_WhenTheTargetIsMissing_RecordsTheExceptionType()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.verify_countersignatures.duration");
        var key = CoseTestKeys.CreateEd25519(host.SecretKeyTypes, CoseTestKeys.Ed25519Seed, "11");
        var parameters = new CoseCountersignatureParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.EdDsa],
            Keys = [key],
        };

        Assert.Throws<ArgumentException>(() =>
            host.Serializer.VerifyStandaloneCountersignature(
                CoseTestKeys.Hex(CoseVectors.V7Mac0),
                CoseTestKeys.Hex(CoseVectors.StandaloneEncrypt0Countersignature),
                CoseCountersignatureTarget.Signature(0),
                parameters
            )
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
    }

    #endregion

    #region AttachCountersignature Tests

    [Fact]
    public async Task AttachCountersignature_WhenACountersignatureIsAttached_RecordsNothing()
    {
        await using var host = new CoseTestHost();
        using var collector = CreateCollector(host, "ncode.cose.countersign.duration");

        host.Serializer.AttachCountersignature(
            CoseTestKeys.Hex(CoseVectors.V11Encrypt0),
            CoseTestKeys.Hex(CoseVectors.StandaloneEncrypt0Countersignature),
            CoseCountersignatureTarget.Message,
            null
        );

        Assert.Empty(collector.GetMeasurementSnapshot());
    }

    #endregion
}
