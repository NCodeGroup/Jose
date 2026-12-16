// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jose.Credentials;
using NCode.Jwt.Issuance;
using NCode.Jwt.Tests.Telemetry;
using NCode.Jwt.Validation;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Validation;

// Each test reads its own container's measurements, and the spans under a parent activity it starts (ADR-1635).
public class DefaultJwtValidatorTelemetryTests
{
    private const string Duration = "ncode.jwt.validate.duration";
    private const string KeyIdText = "kid-text-5d1f";
    private const string ClaimText = "claim-text-8c2e";

    /// <summary>
    /// The name of the meter, as ADR-1636 decision 1 gives it.
    /// </summary>
    private const string MeterName = "NCode.Jwt";

    /// <summary>
    /// Builds a container with a metrics pipeline and the JWT library, and optionally a validation handler that
    /// throws an <see cref="OperationCanceledException"/>.
    /// </summary>
    /// <param name="cancelingHandler">Whether to register the <see cref="CancelingValidationHandler"/>.</param>
    /// <returns>The container.</returns>
    private static ServiceProvider CreateProvider(bool cancelingHandler = false)
    {
        var services = new ServiceCollection();
        services.AddMetrics();
        var jwtLibrary = services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        if (cancelingHandler)
        {
            jwtLibrary.AddJwtValidationHandler<CancelingValidationHandler>();
        }

        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Collects the measurements of the JWT validate duration histogram in the container.
    /// </summary>
    /// <param name="provider">The container that owns the meter factory.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<double> CreateCollector(IServiceProvider provider) =>
        new(provider.GetRequiredService<IMeterFactory>(), MeterName, Duration);

    /// <summary>
    /// Creates a symmetric key whose bytes all equal the given value.
    /// </summary>
    /// <param name="provider">The container that holds the key factory.</param>
    /// <param name="fill">The value of each of the 32 bytes.</param>
    /// <returns>The key, with the identifier <see cref="KeyIdText"/>.</returns>
    private static SecretKey CreateKey(IServiceProvider provider, byte fill) =>
        provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(
                new KeyMetadata { KeyId = KeyIdText },
                Enumerable.Repeat(fill, 32).ToArray()
            );

    /// <summary>
    /// Encodes a token that is signed with <c>HS256</c> and carries the claim <see cref="ClaimText"/>.
    /// </summary>
    /// <param name="provider">The container that holds the JWT issuer and the algorithms.</param>
    /// <param name="key">The key that signs the token.</param>
    /// <param name="cancellationToken">The token that cancels the encoding.</param>
    /// <returns>The task whose result is the token.</returns>
    private static async ValueTask<string> CreateTokenAsync(
        IServiceProvider provider,
        SecretKey key,
        CancellationToken cancellationToken
    )
    {
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;
        Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var parameters = new JwtIssuanceParameters
        {
            SigningCredentials = new JoseSigningCredentials(key, hs256),
            SubjectClaims = [new Claim("sub", ClaimText)],
        };
        return await jwtIssuer.IssueAsync(parameters, cancellationToken);
    }

    /// <summary>
    /// Creates the policy that accepts an <c>HS256</c> token signed by the given key.
    /// </summary>
    /// <param name="key">The key that validates the signature.</param>
    /// <returns>The parameters.</returns>
    private static JwtValidationParameters CreateParameters(SecretKey key) =>
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }.UseValidationKeys([
            key,
        ]);

    #region ValidateAsync Tests

    [Fact]
    public async Task ValidateAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateTokenAsync(provider, key, CancellationToken.None);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(key);
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheParametersAreNullAndNothingListens_ReturnsAFaultedTask()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();

        var validation = validator.ValidateAsync("a.b.c", null!, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<NullReferenceException>(() => validation);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheParametersAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var provider = CreateProvider();
        var validator = provider.GetRequiredService<IJwtValidator>();
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);

        var validation = validator.ValidateAsync("a.b.c", null!, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<NullReferenceException>(() => validation);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsValid_RecordsTheValidateDurationAndSpan()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateTokenAsync(provider, key, CancellationToken.None);
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(key);
        using var spans = new SpanCapture(
            JwtTelemetry.ActivitySourceName,
            JoseTelemetry.ActivitySourceName
        );

        var result = await validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.True(result.IsValid);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.validate");
        var verifySpan = spans.Single(span, "ncode.jose.verify");
        Assert.Equal("HS256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
        Assert.Equal("HS256", verifySpan.GetTagItem("ncode.jose.algorithm"));
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsValid_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateTokenAsync(provider, key, CancellationToken.None);
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(key);

        await validator.ValidateAsync(token, parameters, CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheSignatureFails_RecordsTheFailureCode()
    {
        await using var provider = CreateProvider();
        var token = await CreateTokenAsync(
            provider,
            CreateKey(provider, 1),
            CancellationToken.None
        );
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(CreateKey(provider, 2));
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);

        var result = await validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.NotNull(result.FailureCode);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.validate");
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal(result.FailureCode, tags["error.type"]);
        Assert.Equal(result.FailureCode, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheSignatureFails_RecordsNoTokenClaimKeyOrMessageText()
    {
        await using var provider = CreateProvider();
        var token = await CreateTokenAsync(
            provider,
            CreateKey(provider, 1),
            CancellationToken.None
        );
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(CreateKey(provider, 2));
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);

        var result = await validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.NotNull(result.Exception);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.validate");
        List<string> recorded = [span.OperationName, span.StatusDescription ?? ""];
        recorded.AddRange(tags.Select(tag => $"{tag.Key}={tag.Value}"));
        recorded.AddRange(span.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"));
        string[] secrets = [KeyIdText, ClaimText, token, result.Exception.Message];
        Assert.DoesNotContain(recorded, text => secrets.Any(secret => text.Contains(secret)));
        Assert.Empty(span.Events);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheTokenIsNotAJwt_RecordsOther()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(CreateKey(provider, 1));

        var result = await validator.ValidateAsync(
            "not-a-token",
            parameters,
            CancellationToken.None
        );

        Assert.False(result.IsValid);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("_OTHER", tags["ncode.jose.algorithm"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("invalid_token", tags["error.type"]);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var provider = CreateProvider(cancelingHandler: true);
        var key = CreateKey(provider, 1);
        var token = await CreateTokenAsync(provider, key, CancellationToken.None);
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(key);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        var result = await validator.ValidateAsync(token, parameters, cancellation.Token);

        Assert.IsType<OperationCanceledException>(result.Exception);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
    }

    [Fact]
    public async Task ValidateAsync_WhenAHandlerCancelsAnUncanceledToken_RecordsAFailure()
    {
        await using var provider = CreateProvider(cancelingHandler: true);
        var key = CreateKey(provider, 1);
        var token = await CreateTokenAsync(provider, key, CancellationToken.None);
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(key);

        var result = await validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.IsType<OperationCanceledException>(result.Exception);
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("invalid_token", tags["error.type"]);
    }

    [Fact]
    public async Task ValidateAsync_WhenTheClockSkewIsNegative_RecordsTheExceptionType()
    {
        await using var provider = CreateProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateTokenAsync(provider, key, CancellationToken.None);
        using var collector = CreateCollector(provider);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
            ClockSkew = TimeSpan.FromSeconds(-1),
        }.UseValidationKeys([key]);

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await validator.ValidateAsync(token, parameters, CancellationToken.None)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
    }

    [Fact]
    public async Task ValidateAsync_WhenNoMeterFactoryIsRegistered_StillStartsTheSpan()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        await using var provider = services.BuildServiceProvider();
        var key = CreateKey(provider, 1);
        var token = await CreateTokenAsync(provider, key, CancellationToken.None);
        var validator = provider.GetRequiredService<IJwtValidator>();
        var parameters = CreateParameters(key);
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);

        var result = await validator.ValidateAsync(token, parameters, CancellationToken.None);

        Assert.True(result.IsValid);
        var span = spans.Single(spans.Parent, "ncode.jwt.validate");
        Assert.Equal("HS256", span.GetTagItem("ncode.jose.algorithm"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    #endregion
}
