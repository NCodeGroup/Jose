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
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Tests.Issuance;

// Each test reads its own container's measurements, and the spans under a parent activity it starts (ADR-1635).
public class DefaultJwtIssuerTelemetryTests
{
    private const string Duration = "ncode.jwt.encode.duration";

    /// <summary>
    /// The name of the meter, as ADR-1636 decision 1 gives it.
    /// </summary>
    private const string MeterName = "NCode.Jwt";

    /// <summary>
    /// Builds a container with a metrics pipeline and the JWT library.
    /// </summary>
    /// <returns>The container.</returns>
    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddMetrics();
        services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Collects the measurements of the JWT encode duration histogram in the container.
    /// </summary>
    /// <param name="provider">The container that owns the meter factory.</param>
    /// <returns>The collector.</returns>
    private static MetricCollector<double> CreateCollector(IServiceProvider provider) =>
        new(provider.GetRequiredService<IMeterFactory>(), MeterName, Duration);

    /// <summary>
    /// Creates the parameters of a token that is signed with <c>HS256</c> or encrypted with <c>dir</c> and
    /// <c>A256GCM</c>.
    /// </summary>
    /// <param name="provider">The container that holds the algorithms and the key factory.</param>
    /// <param name="encrypt">Whether to encrypt the token instead of signing it.</param>
    /// <returns>The parameters.</returns>
    private static JwtIssuanceParameters CreateParameters(IServiceProvider provider, bool encrypt)
    {
        var key = provider
            .GetRequiredService<ISecretKeyFactory>()
            .CreateSymmetric(new KeyMetadata { KeyId = "kid-1" }, new byte[32]);
        var algorithms = provider.GetRequiredService<IAlgorithmCollectionProvider>().Collection;

        if (!encrypt)
        {
            Assert.True(algorithms.TryGetSignatureAlgorithm("HS256", out var hs256));
            return new JwtIssuanceParameters
            {
                SigningCredentials = new JoseSigningCredentials(key, hs256),
                SubjectClaims = [new Claim("sub", "alice")],
            };
        }

        Assert.True(algorithms.TryGetKeyManagementAlgorithm("dir", out var direct));
        Assert.True(algorithms.TryGetAuthenticatedEncryptionAlgorithm("A256GCM", out var a256Gcm));
        return new JwtIssuanceParameters
        {
            EncryptionCredentials = new JoseEncryptionCredentials(key, direct, a256Gcm),
            SubjectClaims = [new Claim("sub", "alice")],
        };
    }

    #region IssueAsync Tests

    [Fact]
    public async Task IssueAsync_WhenAwaited_LeavesTheCallersActivityCurrent()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var parameters = CreateParameters(provider, encrypt: false);
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);
        var callersActivity = Activity.Current;

        await jwtIssuer.IssueAsync(parameters, CancellationToken.None);

        Assert.NotNull(callersActivity);
        Assert.Same(callersActivity, Activity.Current);
    }

    [Fact]
    public async Task IssueAsync_WhenTheParametersAreNullAndNothingListens_ReturnsAFaultedTask()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();

        var encoding = jwtIssuer.IssueAsync(null!, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<NullReferenceException>(() => encoding);
    }

    [Fact]
    public async Task IssueAsync_WhenTheParametersAreNullAndASpanListens_ReturnsAFaultedTask()
    {
        await using var provider = CreateProvider();
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);

        var encoding = jwtIssuer.IssueAsync(null!, CancellationToken.None).AsTask();

        await Assert.ThrowsAsync<NullReferenceException>(() => encoding);
    }

    [Fact]
    public async Task IssueAsync_WhenAJwtIsSigned_RecordsTheEncodeDurationAndSpan()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider);
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var parameters = CreateParameters(provider, encrypt: false);
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);

        await jwtIssuer.IssueAsync(parameters, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.encode");
        Assert.Equal("HS256", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
        Assert.False(tags.ContainsKey("error.type"));
        Assert.Equal(ActivityKind.Internal, span.Kind);
        Assert.Equal("HS256", span.GetTagItem("ncode.jose.algorithm"));
        Assert.Equal("success", span.GetTagItem("ncode.jose.outcome"));
    }

    [Fact]
    public async Task IssueAsync_WhenAJwtIsSigned_RecordsSecondsInTheAdvisedBuckets()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider);
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var parameters = CreateParameters(provider, encrypt: false);

        await jwtIssuer.IssueAsync(parameters, CancellationToken.None);

        var histogram = Assert.IsType<Histogram<double>>(collector.Instrument);
        Assert.Equal("s", histogram.Unit);
        Assert.Equal(16, histogram.Advice?.HistogramBucketBoundaries?.Count);
    }

    [Fact]
    public async Task IssueAsync_WhenAJwtIsEncrypted_RecordsTheKeyManagementAlgorithm()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider);
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var parameters = CreateParameters(provider, encrypt: true);

        await jwtIssuer.IssueAsync(parameters, CancellationToken.None);

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("dir", tags["ncode.jose.algorithm"]);
        Assert.Equal("success", tags["ncode.jose.outcome"]);
    }

    [Fact]
    public async Task IssueAsync_WhenNoCredentialsAreGiven_RecordsTheExceptionType()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider);
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        using var spans = new SpanCapture(JwtTelemetry.ActivitySourceName);

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await jwtIssuer.IssueAsync(new JwtIssuanceParameters(), CancellationToken.None)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        var span = spans.Single(spans.Parent, "ncode.jwt.encode");
        Assert.Equal("_OTHER", tags["ncode.jose.algorithm"]);
        Assert.Equal("failure", tags["ncode.jose.outcome"]);
        Assert.Equal("System.ArgumentException", tags["error.type"]);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
    }

    [Fact]
    public async Task IssueAsync_WhenTheCallersTokenIsCanceled_RecordsCanceled()
    {
        await using var provider = CreateProvider();
        using var collector = CreateCollector(provider);
        var jwtIssuer = provider.GetRequiredService<IJwtIssuer>();
        var parameters = CreateParameters(provider, encrypt: true);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await jwtIssuer.IssueAsync(parameters, cancellation.Token)
        );

        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        Assert.Equal("canceled", tags["ncode.jose.outcome"]);
        Assert.Equal("System.OperationCanceledException", tags["error.type"]);
    }

    #endregion
}
