// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Buffers;
using NCode.Cose;
using NCode.Cose.Algorithms;
using NCode.Cwt.Issuance;
using NCode.Cwt.Validation;

namespace NCode.Cwt.Tests.Telemetry;

// Each test reads its own container's measurements, and the spans under a parent activity it starts (ADR-1635).
public class CwtTelemetryTests
{
    private const string IssuerText = "https://issuer-text-6b2c.example";
    private const string SubjectText = "subject-text-9d4a";
    private const string KeyIdText = "kid-text-1e8f";

    /// <summary>
    /// The name of the meter, as ADR-1636 decision 1 gives it.
    /// </summary>
    private const string MeterName = "NCode.Cwt";

    /// <summary>
    /// Collects the measurements of the named duration histogram in the host's container.
    /// </summary>
    /// <param name="host">The host that owns the meter factory.</param>
    /// <param name="name">The name of the instrument.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<double> CreateCollector(CwtTestHost host, string name) =>
        new(host.Services.GetRequiredService<IMeterFactory>(), MeterName, name);

    /// <summary>
    /// Creates the parameters of a token signed with <c>ES256</c>, which the given credentials may encrypt.
    /// </summary>
    /// <param name="host">The host that holds the keys.</param>
    /// <param name="encryptionCredentials">The credentials that encrypt the token, or <see langword="null"/>.</param>
    /// <returns>The parameters.</returns>
    private static CwtIssuanceParameters CreateIssuance(
        CwtTestHost host,
        CoseCredentials? encryptionCredentials = null
    ) =>
        new()
        {
            Credentials = new CoseCredentials(host.EcPrivateKey(KeyIdText), CoseAlgorithms.Es256),
            Issuer = IssuerText,
            Subject = SubjectText,
            ExpiresAt = CwtTestHost.StartTime + TimeSpan.FromHours(1),
            EncryptionCredentials = encryptionCredentials,
        };

    /// <summary>
    /// Creates the policy that accepts an <c>ES256</c> token of the given issuer.
    /// </summary>
    /// <param name="host">The host that holds the keys.</param>
    /// <param name="issuer">The one issuer the policy accepts.</param>
    /// <returns>The parameters.</returns>
    private static CwtValidationParameters CreateValidation(CwtTestHost host, string issuer) =>
        new()
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [issuer],
            ValidationKeys = [host.EcPublicKey(KeyIdText)],
        };

    /// <summary>
    /// Creates the parameters that countersign a token with an <c>ES256</c> key.
    /// </summary>
    /// <param name="host">The host that holds the keys.</param>
    /// <returns>The parameters.</returns>
    private static CwtCountersigningParameters CreateCountersigning(CwtTestHost host) =>
        new()
        {
            Countersigner = new CoseSigner(
                new CoseCredentials(host.EcPrivateKey(KeyIdText), CoseAlgorithms.Es256)
            ),
        };

    /// <summary>
    /// Creates the parameters that encrypt a token with an <c>A128GCM</c> key.
    /// </summary>
    /// <param name="host">The host that holds the keys.</param>
    /// <returns>The parameters.</returns>
    private static CwtEncryptionParameters CreateEncryption(CwtTestHost host) =>
        new() { Credentials = new CoseCredentials(host.Aes(), CoseAlgorithms.A128Gcm) };

    #region IssueAsync Tests

    [Fact]
    public async Task IssueAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new CwtTestHost();
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task IssueAsync_WhenTheParametersAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new CwtTestHost();
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);

        var issuance = host.Issuer.IssueAsync(null!, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => issuance);
    }

    [Fact]
    public async Task IssueAsync_WhenATokenIsSigned_RecordsTheIssueDurationAndSpan()
    {
        await using var host = new CwtTestHost();
        using var collector = CreateCollector(host, "ncode.cwt.issue.duration");
        using var spans = new SpanCapture(
            CwtTelemetry.ActivitySourceName,
            CoseTelemetry.ActivitySourceName
        );

        await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.issue");
        var signSpan = spans.Single(span, "ncode.cose.sign");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("ES256", span.GetTagItem("ncode.cose.algorithm"));
        Assert.Equal("sign1", signSpan.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task IssueAsync_WhenATokenIsSigned_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new CwtTestHost();
        using var collector = CreateCollector(host, "ncode.cwt.issue.duration");

        await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task IssueAsync_WhenATokenIsEncrypted_RecordsTheEncryptionAlgorithm()
    {
        await using var host = new CwtTestHost();
        using var collector = CreateCollector(host, "ncode.cwt.issue.duration");
        var issuance = CreateIssuance(
            host,
            new CoseCredentials(host.Aes(), CoseAlgorithms.A128Gcm)
        );

        await host.Issuer.IssueAsync(issuance, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    #endregion

    #region CountersignAsync Tests

    [Fact]
    public async Task CountersignAsync_WhenATokenIsCountersigned_RecordsTheCountersignDurationAndSpan()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.countersign.duration");
        using var spans = new SpanCapture(
            CwtTelemetry.ActivitySourceName,
            CoseTelemetry.ActivitySourceName
        );

        await host.Issuer.CountersignAsync(
            token,
            CreateCountersigning(host),
            CancellationToken.None
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.countersign");
        var coseSpan = spans.Single(span, "ncode.cose.countersign");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("ES256", span.GetTagItem("ncode.cose.algorithm"));
        Assert.Equal("sign1", coseSpan.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task CountersignStandaloneAsync_WhenATokenIsCountersigned_RecordsTheCountersignDuration()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.countersign.duration");

        await host.Issuer.CountersignStandaloneAsync(
            token,
            CreateCountersigning(host),
            CancellationToken.None
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    [Fact]
    public async Task CountersignAsync_WhenTheTokenIsEncrypted_RecordsTheExceptionType()
    {
        await using var host = new CwtTestHost();
        var issuance = CreateIssuance(
            host,
            new CoseCredentials(host.Aes(), CoseAlgorithms.A128Gcm)
        );
        var token = await host.Issuer.IssueAsync(issuance, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.countersign.duration");

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.CountersignAsync(
                token,
                CreateCountersigning(host),
                CancellationToken.None
            )
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
    }

    #endregion

    #region Encrypt Tests

    [Fact]
    public async Task Encrypt_WhenATokenIsEncrypted_RecordsTheEncryptDurationAndSpan()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.encrypt.duration");
        using var spans = new SpanCapture(
            CwtTelemetry.ActivitySourceName,
            CoseTelemetry.ActivitySourceName
        );

        host.Issuer.Encrypt(token, CreateEncryption(host));

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.encrypt");
        var coseSpan = spans.Single(span, "ncode.cose.encrypt");
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("A128GCM", span.GetTagItem("ncode.cose.algorithm"));
        Assert.Equal("encrypt0", coseSpan.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task Encrypt_WhenATokenIsEncrypted_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.encrypt.duration");

        host.Issuer.Encrypt(token, CreateEncryption(host));

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task Encrypt_WhenTheTokenIsEncrypted_RecordsTheExceptionTypeAndAnErrorSpan()
    {
        await using var host = new CwtTestHost();
        var issuance = CreateIssuance(
            host,
            new CoseCredentials(host.Aes(), CoseAlgorithms.A128Gcm)
        );
        var token = await host.Issuer.IssueAsync(issuance, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.encrypt.duration");
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);

        var exception = Assert.Throws<ArgumentException>(() =>
            host.Issuer.Encrypt(token, CreateEncryption(host))
        );

        Assert.Equal("token", exception.ParamName);
        Assert.StartsWith(
            "Only a token whose message is signed or authenticated, not an encrypted one, is encrypted.",
            exception.Message
        );
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.encrypt");
        Assert.Equal("A128GCM", tags["ncode.cose.algorithm"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
        Assert.Equal("System.ArgumentException", span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task Encrypt_WhenTheMessageIsUntagged_RecordsTheFailureCodeAndAnErrorSpan()
    {
        await using var host = new CwtTestHost();
        var token = await host.Serializer.EncodeSign1Async(
            CwtTestHost.Hex(CwtTestHost.ClaimsA1),
            new CoseCredentials(host.EcPrivateKey(KeyIdText), CoseAlgorithms.Es256),
            new CoseEncodingParameters { OmitTag = true },
            CancellationToken.None
        );
        using var collector = CreateCollector(host, "ncode.cwt.encrypt.duration");
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);

        var exception = Assert.Throws<CoseException>(() =>
            host.Issuer.Encrypt(token, CreateEncryption(host))
        );

        Assert.Equal(CoseFailureCodes.UntaggedMessage, exception.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.encrypt");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(CoseFailureCodes.UntaggedMessage, tags["error.type"]);
        Assert.Equal(CoseFailureCodes.UntaggedMessage, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    #endregion

    #region ValidateAsync Tests

    [Fact]
    public async Task ValidateAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        var parameters = CreateValidation(host, IssuerText);
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await host.Validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheParametersAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new CwtTestHost();
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);

        var validation = host
            .Validator.ValidateAsync(new byte[] { 0xA0 }, null!, CancellationToken.None)
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => validation);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsValid_RecordsTheValidateDurationAndSpan()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.validate.duration");
        var parameters = CreateValidation(host, IssuerText);
        using var spans = new SpanCapture(
            CwtTelemetry.ActivitySourceName,
            CoseTelemetry.ActivitySourceName
        );

        var result = await host.Validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.True(result.IsValid, result.FailureReason);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.validate");
        var verifySpan = spans.Single(span, "ncode.cose.verify");
        Assert.Equal("ES256", tags["ncode.cose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
        Assert.Equal("sign1", verifySpan.GetTagItem("ncode.cose.message_type"));
    }

    [Fact]
    public async Task ValidateAsync_WhenTheIssuerIsRejected_RecordsTheFailureCode()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.validate.duration");
        var parameters = CreateValidation(host, "https://other.example");
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);

        var result = await host.Validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.Equal(CwtValidationFailureCodes.InvalidIssuer, result.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.validate");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(result.FailureCode, tags["error.type"]);
        Assert.Equal(result.FailureCode, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheIssuerIsRejected_RecordsNoTokenClaimKeyOrReasonText()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.validate.duration");
        var parameters = CreateValidation(host, "https://other.example");
        using var spans = new SpanCapture(CwtTelemetry.ActivitySourceName);

        var result = await host.Validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.False(result.IsValid);
        var reason = Assert.IsType<string>(result.FailureReason);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.cwt.validate");
        List<string> recorded = [span.OperationName, span.StatusDescription ?? ""];
        recorded.AddRange(tags.Select(tag => $"{tag.Key}={tag.Value}"));
        recorded.AddRange(span.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"));
        var tokenText = BinaryTextEncoding.EncodeToString(token, BinaryTextFormat.HexUpper);
        string[] secrets = [IssuerText, SubjectText, KeyIdText, tokenText, reason];
        Assert.DoesNotContain(recorded, text => secrets.Any(secret => text.Contains(secret)));
        Assert.Empty(span.Events);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsNotCose_RecordsOther()
    {
        await using var host = new CwtTestHost();
        using var collector = CreateCollector(host, "ncode.cwt.validate.duration");
        var parameters = CreateValidation(host, IssuerText);

        var result = await host.Validator.ValidateAsync(
            new byte[] { 0xA0 },
            parameters,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("_OTHER", tags["ncode.cose.algorithm"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(result.FailureCode, tags["error.type"]);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var host = new CwtTestHost();
        var token = await host.Issuer.IssueAsync(CreateIssuance(host), CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.cwt.validate.duration");
        var parameters = CreateValidation(host, IssuerText);
        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            host.Validator.ValidateAsync(token, parameters, canceled.Token).AsTask()
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
    }

    #endregion
}
