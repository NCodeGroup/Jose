// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Jwt.SdJwt.Issuance;
using NCode.Jwt.SdJwt.Presentation;
using NCode.Jwt.SdJwt.Verification;
using NCode.Jwt.Validation;

namespace NCode.Jwt.SdJwt.Tests.Telemetry;

// Each test reads its own container's measurements, and the spans under a parent activity it starts (ADR-1635).
public class SdJwtTelemetryTests
{
    private const string ClaimText = "claim-text-4b7d";

    /// <summary>
    /// The name of the meter, as ADR-1636 decision 1 gives it.
    /// </summary>
    private const string MeterName = "NCode.Jwt.SdJwt";

    private const string ClaimsJson =
        """{"iss":"https://issuer.example","given_name":"claim-text-4b7d"}""";

    /// <summary>
    /// Collects the measurements of the named SD-JWT duration histogram in the host's container.
    /// </summary>
    /// <param name="host">The host whose container owns the meter factory.</param>
    /// <param name="name">The name of the histogram.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<double> CreateCollector(SdJwtTestHost host, string name) =>
        new(host.ServiceProvider.GetRequiredService<IMeterFactory>(), MeterName, name);

    /// <summary>
    /// Issues an SD-JWT whose <c>given_name</c> claim is selectively disclosable and which binds the holder's key.
    /// </summary>
    /// <param name="host">The host that holds the issuer.</param>
    /// <param name="cancellationToken">The token that cancels the issuance.</param>
    /// <returns>The task whose result is the issued SD-JWT.</returns>
    private static ValueTask<SelectiveDisclosureJwt> IssueAsync(
        SdJwtTestHost host,
        CancellationToken cancellationToken
    ) =>
        host.Issuer.IssueAsync(
            new SdJwtIssuanceParameters
            {
                SigningCredentials = host.IssuerCredentials,
                Claims = JsonElement.Parse(ClaimsJson),
                DisclosablePaths = ["/given_name"],
                HolderKey = host.HolderJwk,
            },
            cancellationToken
        );

    /// <summary>
    /// Presents an SD-JWT with every disclosure and no Key Binding JWT.
    /// </summary>
    /// <param name="host">The host that holds the holder.</param>
    /// <param name="sdJwt">The SD-JWT to present.</param>
    /// <param name="cancellationToken">The token that cancels the presentation.</param>
    /// <returns>The task whose result is the presentation.</returns>
    private static ValueTask<string> PresentAsync(
        SdJwtTestHost host,
        SelectiveDisclosureJwt sdJwt,
        CancellationToken cancellationToken
    ) =>
        host.Holder.CreatePresentationAsync(
            new SdJwtPresentationParameters { SdJwt = sdJwt, Disclosures = [.. sdJwt.Disclosures] },
            cancellationToken
        );

    /// <summary>
    /// Creates the verification policy: the issuer's key and <c>ES256</c>, and optionally a Key Binding JWT
    /// requirement.
    /// </summary>
    /// <param name="host">The host that holds the issuer's key.</param>
    /// <param name="requireKeyBinding">Whether the verifier requires a Key Binding JWT.</param>
    /// <returns>The parameters.</returns>
    private static SdJwtVerificationParameters CreateParameters(
        SdJwtTestHost host,
        bool requireKeyBinding
    ) =>
        new()
        {
            IssuerJwtParameters = host.CreateIssuerJwtParameters(),
            KeyBinding = requireKeyBinding
                ? new SdJwtKeyBindingRequirement
                {
                    Audience = "https://verifier.example",
                    Nonce = "nonce-1",
                    ValidSignatureAlgorithms = [SdJwtTestHost.Es256],
                    MaxAge = TimeSpan.FromMinutes(5),
                }
                : null,
        };

    #region IssueAsync Tests

    [Fact]
    public async Task IssueAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new SdJwtTestHost();
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await IssueAsync(host, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task IssueAsync_WhenTheParametersAreNullAndNothingListens_ReturnsAFaultedTask()
    {
        await using var host = new SdJwtTestHost();

        var issuance = host.Issuer.IssueAsync(null!, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => issuance);
    }

    [Fact]
    public async Task IssueAsync_WhenTheParametersAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new SdJwtTestHost();
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        var issuance = host.Issuer.IssueAsync(null!, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => issuance);
    }

    [Fact]
    public async Task IssueAsync_WhenAnSdJwtIsIssued_RecordsTheIssueDurationAndSpan()
    {
        await using var host = new SdJwtTestHost();
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.issue.duration");
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        await IssueAsync(host, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.sd_jwt.issue");
        Assert.Equal("ES256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("ES256", span.GetTagItem("ncode.jose.algorithm"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public async Task IssueAsync_WhenAnSdJwtIsIssued_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new SdJwtTestHost();
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.issue.duration");

        await IssueAsync(host, CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task IssueAsync_WhenAPathNamesNoClaim_RecordsTheExceptionType()
    {
        await using var host = new SdJwtTestHost();
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.issue.duration");
        var options = new SdJwtIssuanceParameters
        {
            SigningCredentials = host.IssuerCredentials,
            Claims = JsonElement.Parse(ClaimsJson),
            DisclosablePaths = ["/family_name"],
        };

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await host.Issuer.IssueAsync(options, CancellationToken.None)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
    }

    [Fact]
    public async Task IssueAsync_WhenNoMeterFactoryIsRegistered_StillStartsTheSpan()
    {
        await using var host = new SdJwtTestHost(configureServices: services =>
            services.RemoveAll<IMeterFactory>()
        );
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        await IssueAsync(host, CancellationToken.None);

        var span = spans.Single(spans.Parent, "ncode.jwt.sd_jwt.issue");
        Assert.Equal("ES256", span.GetTagItem("ncode.jose.algorithm"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    #endregion

    #region CreatePresentationAsync Tests

    [Fact]
    public async Task CreatePresentationAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await PresentAsync(host, sdJwt, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task CreatePresentationAsync_WhenTheParametersAreNullAndNothingListens_ReturnsAFaultedTask()
    {
        await using var host = new SdJwtTestHost();

        var presentation = host
            .Holder.CreatePresentationAsync(null!, CancellationToken.None)
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => presentation);
    }

    [Fact]
    public async Task CreatePresentationAsync_WhenTheParametersAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new SdJwtTestHost();
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        var presentation = host
            .Holder.CreatePresentationAsync(null!, CancellationToken.None)
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => presentation);
    }

    [Fact]
    public async Task CreatePresentationAsync_WhenAPresentationIsMade_RecordsThePresentDurationAndSpan()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.present.duration");
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        await PresentAsync(host, sdJwt, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.sd_jwt.present");
        Assert.Equal("ES256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public async Task CreatePresentationAsync_WhenAPresentationIsMade_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.present.duration");

        await PresentAsync(host, sdJwt, CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task CreatePresentationAsync_WhenTheIssuerJwtIsNotAJwt_RecordsTheFailureCode()
    {
        await using var host = new SdJwtTestHost();
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.present.duration");
        var sdJwt = new SelectiveDisclosureJwt("not-a-jwt", [], keyBindingJwt: null);

        await Assert.ThrowsAsync<SdJwtException>(async () =>
            await PresentAsync(host, sdJwt, CancellationToken.None)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("_OTHER", tags["ncode.jose.algorithm"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(SdJwtVerificationFailureCodes.InvalidSdJwt, tags["error.type"]);
    }

    #endregion

    #region VerifyAsync Tests

    [Fact]
    public async Task VerifyAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        var presentation = await PresentAsync(host, sdJwt, CancellationToken.None);
        var parameters = CreateParameters(host, requireKeyBinding: false);
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await host.Verifier.VerifyAsync(presentation, parameters, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task VerifyAsync_WhenThePresentationIsNullAndNothingListens_ReturnsAFaultedTask()
    {
        await using var host = new SdJwtTestHost();
        var parameters = CreateParameters(host, requireKeyBinding: false);

        var verification = host
            .Verifier.VerifyAsync(null!, parameters, CancellationToken.None)
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => verification);
    }

    [Fact]
    public async Task VerifyAsync_WhenThePresentationIsNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var host = new SdJwtTestHost();
        var parameters = CreateParameters(host, requireKeyBinding: false);
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        var verification = host
            .Verifier.VerifyAsync(null!, parameters, CancellationToken.None)
            .AsTask();

        await Assert.ThrowsAsync<ArgumentNullException>(() => verification);
    }

    [Fact]
    public async Task VerifyAsync_WhenThePresentationVerifies_RecordsTheVerifyDurationAndSpan()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        var presentation = await PresentAsync(host, sdJwt, CancellationToken.None);
        var parameters = CreateParameters(host, requireKeyBinding: false);
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.verify.duration");
        using var spans = new SpanCapture(
            SdJwtTelemetry.ActivitySourceName,
            JwtTelemetry.ActivitySourceName
        );

        var result = await host.Verifier.VerifyAsync(
            presentation,
            parameters,
            CancellationToken.None
        );

        Assert.True(result.IsValid);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.sd_jwt.verify");
        var validateSpan = spans.Single(span, "ncode.jwt.validate");
        Assert.Equal("ES256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
        Assert.Equal("success", validateSpan.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public async Task VerifyAsync_WhenThePresentationVerifies_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        var presentation = await PresentAsync(host, sdJwt, CancellationToken.None);
        var parameters = CreateParameters(host, requireKeyBinding: false);
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.verify.duration");

        await host.Verifier.VerifyAsync(presentation, parameters, CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task VerifyAsync_WhenTheKeyBindingIsMissing_RecordsTheFailureCode()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        var presentation = await PresentAsync(host, sdJwt, CancellationToken.None);
        var parameters = CreateParameters(host, requireKeyBinding: true);
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.verify.duration");
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        var result = await host.Verifier.VerifyAsync(
            presentation,
            parameters,
            CancellationToken.None
        );

        Assert.Equal(SdJwtVerificationFailureCodes.KeyBindingRequired, result.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.sd_jwt.verify");
        Assert.Equal(SdJwtVerificationFailureCodes.KeyBindingRequired, tags["error.type"]);
        Assert.Equal(
            SdJwtVerificationFailureCodes.KeyBindingRequired,
            span.GetTagItem("error.type")
        );
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task VerifyAsync_WhenTheKeyBindingIsMissing_RecordsNoPresentationClaimOrReasonText()
    {
        await using var host = new SdJwtTestHost();
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        var presentation = await PresentAsync(host, sdJwt, CancellationToken.None);
        var parameters = CreateParameters(host, requireKeyBinding: true);
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.verify.duration");
        using var spans = new SpanCapture(SdJwtTelemetry.ActivitySourceName);

        var result = await host.Verifier.VerifyAsync(
            presentation,
            parameters,
            CancellationToken.None
        );

        Assert.Equal(SdJwtVerificationFailureCodes.KeyBindingRequired, result.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.sd_jwt.verify");
        List<string> recorded = [span.OperationName, span.StatusDescription ?? ""];
        recorded.AddRange(tags.Select(tag => $"{tag.Key}={tag.Value}"));
        recorded.AddRange(span.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"));
        string[] secrets = [ClaimText, presentation, result.FailureReason ?? ""];
        Assert.DoesNotContain(recorded, text => secrets.Any(secret => text.Contains(secret)));
        Assert.Empty(span.Events);
    }

    [Fact]
    public async Task VerifyAsync_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var host = new SdJwtTestHost(configureServices: services =>
            services.AddSingleton<IJwtValidationHandler, CancelingValidationHandler>()
        );
        var sdJwt = await IssueAsync(host, CancellationToken.None);
        var presentation = await PresentAsync(host, sdJwt, CancellationToken.None);
        var parameters = CreateParameters(host, requireKeyBinding: false);
        using var collector = CreateCollector(host, "ncode.jwt.sd_jwt.verify.duration");
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await host.Verifier.VerifyAsync(presentation, parameters, cancellation.Token)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
    }

    #endregion

    /// <summary>
    /// A validation handler that throws an <see cref="OperationCanceledException"/> for the caller's token, as a handler
    /// that observes a canceled token does.
    /// </summary>
    private sealed class CancelingValidationHandler : IJwtValidationHandler
    {
        /// <summary>
        /// Throws an <see cref="OperationCanceledException"/> for the caller's token.
        /// </summary>
        /// <param name="context">The validation context.</param>
        /// <param name="cancellationToken">The caller's token.</param>
        /// <returns>A faulted task.</returns>
        public ValueTask HandleAsync(
            JwtValidationContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromException(new OperationCanceledException(cancellationToken));
    }
}
