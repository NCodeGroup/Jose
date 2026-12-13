// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Discovery.Tests.KeySets;

/// <summary>
/// Provides unit tests for the <see cref="DefaultJsonWebKeySetSource"/> class and its cached copy.
/// </summary>
public class DefaultJsonWebKeySetSourceTests : IAsyncLifetime
{
    private const string SourceAddress = "https://issuer.example/jwks";

    private DiscoveryOptions Settings { get; } = new();
    private FakeTimeProvider Time { get; } =
        new(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
    private FakeLogger<DefaultJsonWebKeySetSource> SourceLogger { get; } = new();
    private StubHttpMessageHandler DefaultStub { get; } = new();
    private StubHttpMessageHandler PrivateStub { get; } = new();
    private ServiceProvider Services { get; }
    private DefaultJsonWebKeySetSource Source { get; }

    public DefaultJsonWebKeySetSourceTests()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSecretsLibrary().AddJoseLibrary();
        services
            .AddHttpClient(DiscoveryHttpClientNames.Default)
            .ConfigurePrimaryHttpMessageHandler(() => DefaultStub);
        services
            .AddHttpClient(DiscoveryHttpClientNames.PrivateNetwork)
            .ConfigurePrimaryHttpMessageHandler(() => PrivateStub);
        Services = services.BuildServiceProvider();

        Source = CreateSource(SourceAddress);
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
        DefaultStub.Dispose();
        PrivateStub.Dispose();
    }

    private DefaultJsonWebKeySetSource CreateSource(string address)
    {
        var factory = Services.GetRequiredService<IHttpClientFactory>();
        var optionsAccessor = new OptionsWrapper<DiscoveryOptions>(Settings);
        var fetcher = new DocumentFetcher(factory, optionsAccessor, Time);

        var projectionCatalog = Services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypeCatalog = Services.GetRequiredService<ISecretKeyTypeCatalog>();
        var reader = new JsonWebKeySetReader(
            projectionCatalog,
            keyTypeCatalog,
            NullLogger<JsonWebKeySetReader>.Instance
        );

        var sourceOptions = new JsonWebKeySetSourceOptions { Address = address };
        return new DefaultJsonWebKeySetSource(
            sourceOptions,
            fetcher,
            reader,
            optionsAccessor,
            Time,
            SourceLogger,
            new DiscoveryMetrics(meterFactory: null)
        );
    }

    private string CreateKeySet(params string[] keyIds)
    {
        var keys = keyIds.Select(keyId => DiscoveryTestKeys.CreateSigningKey(Services, keyId));
        return DiscoveryTestKeys.CreateKeySet(Services, keys);
    }

    private void EnqueueKeySet(params string[] keyIds)
    {
        DefaultStub.Enqueue(StubHttpMessageHandler.Json(CreateKeySet(keyIds)));
    }

    private void EnqueueStatus(HttpStatusCode status)
    {
        DefaultStub.Enqueue(new HttpResponseMessage(status));
    }

    private void EnqueueKeySetWithAPrivateKey(string keyId)
    {
        var withPrivateKey = CreateKeySet(keyId)
            .Replace("]}", """,{"kty":"oct","k":"c2VjcmV0"}]}""");
        DefaultStub.Enqueue(StubHttpMessageHandler.Json(withPrivateKey));
    }

    private async ValueTask<DiscoveryException> GetKeysFailureAsync(
        string? keyId,
        CancellationToken cancellationToken
    )
    {
        return await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Source.GetKeysAsync(keyId, cancellationToken)
        );
    }

    #region GetKeysAsync Tests

    [Fact]
    public async Task GetKeysAsync_WhenTheCopyIsFresh_AnswersFromItWithOneRequest()
    {
        EnqueueKeySet("key-1");

        var first = await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(59));
        var second = await Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], first.Select(key => key.KeyId));
        Assert.Same(first, second);
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheCopyHasExpired_FetchesAgain()
    {
        EnqueueKeySet("key-1");
        EnqueueKeySet("key-2");

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var keys = await Source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-2"], keys.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheKeyIdIsUnknownAfterTheCooldown_RefreshesTheSet()
    {
        EnqueueKeySet("key-1");
        EnqueueKeySet("key-1", "key-2");

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(30));
        var keys = await Source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-1", "key-2"], keys.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheKeyIdIsUnknownAgainWithinTheCooldown_DoesNotFetchAThirdTime()
    {
        EnqueueKeySet("key-1");
        EnqueueKeySet("key-1");

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(30));
        await Source.GetKeysAsync("key-2", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(29));
        var keys = await Source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheCallerNamesNoKeyId_DoesNotRefresh()
    {
        EnqueueKeySet("key-1");

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(30));
        var keys = await Source.GetKeysAsync(null, CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRefreshFailsWithinTheStaleLifetime_AnswersWithTheLastGoodSet()
    {
        EnqueueKeySet("key-1");
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(119));
        var keys = await Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRefreshFailsAfterTheStaleLifetime_ThrowsFetchFailed()
    {
        EnqueueKeySet("key-1");
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(2));
        var exception = await GetKeysFailureAsync("key-1", CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFirstFetchFailedWithinTheCooldown_ThrowsTheRememberedFailure()
    {
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        var first = await GetKeysFailureAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(29));
        var second = await GetKeysFailureAsync("key-1", CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, second.FailureCode);
        Assert.Same(first, second.InnerException);
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFirstFetchFailedAndTheCooldownHasPassed_FetchesAgain()
    {
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);
        EnqueueKeySet("key-1");

        await GetKeysFailureAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(30));
        var keys = await Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRefreshedSetHoldsAPrivateKey_ThrowsPrivateKeyRefused()
    {
        EnqueueKeySet("key-1");
        EnqueueKeySetWithAPrivateKey("key-1");

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var exception = await GetKeysFailureAsync("key-1", CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
    }

    [Fact]
    public async Task GetKeysAsync_WhenARefreshWasRefusedForAPrivateKeyWithinTheCooldown_ThrowsWithoutTheDroppedCopy()
    {
        EnqueueKeySet("key-1");
        EnqueueKeySetWithAPrivateKey("key-1");

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        await GetKeysFailureAsync("key-1", CancellationToken.None);
        var exception = await GetKeysFailureAsync("key-1", CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheServerConfirmsTheCopy_KeepsItForAnotherLifetime()
    {
        var response = StubHttpMessageHandler.Json(CreateKeySet("key-1"));
        response.Headers.ETag = new EntityTagHeaderValue("\"v1\"");
        DefaultStub.Enqueue(response);
        EnqueueStatus(HttpStatusCode.NotModified);

        var first = await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var second = await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(59));
        var third = await Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Same(first, second);
        Assert.Same(first, third);
        Assert.Equal(2, DefaultStub.Requests.Count);
        Assert.Equal("\"v1\"", DefaultStub.Requests[1].Headers.IfNoneMatch.ToString());
    }

    [Fact]
    public async Task GetKeysAsync_WhenCallersOverlap_ShareOneFetch()
    {
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        DefaultStub.Enqueue((_, _) => gate.Task);

        var first = Source.GetKeysAsync("key-1", CancellationToken.None).AsTask();
        var second = Source.GetKeysAsync("key-1", CancellationToken.None).AsTask();
        gate.SetResult(StubHttpMessageHandler.Json(CreateKeySet("key-1")));
        var firstKeys = await first;
        var secondKeys = await second;

        Assert.Equal(["key-1"], firstKeys.Select(key => key.KeyId));
        Assert.Same(firstKeys, secondKeys);
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenOneOverlappingCallerIsCancelled_TheOtherStillGetsTheKeys()
    {
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        DefaultStub.Enqueue((_, _) => gate.Task);
        using var cancellation = new CancellationTokenSource();

        var cancelled = Source.GetKeysAsync("key-1", cancellation.Token).AsTask();
        var waiting = Source.GetKeysAsync("key-1", CancellationToken.None).AsTask();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        gate.SetResult(StubHttpMessageHandler.Json(CreateKeySet("key-1")));
        var keys = await waiting;

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheCallersTokenIsAlreadyCancelled_ThrowsOperationCanceled()
    {
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        DefaultStub.Enqueue((_, _) => gate.Task);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await Source.GetKeysAsync("key-1", cancellation.Token)
        );
    }

    [Fact]
    public async Task GetKeysAsync_WhenAnEarlierCallersTokenWasAlreadyCancelled_AnswersFromTheSharedFetch()
    {
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        DefaultStub.Enqueue((_, _) => gate.Task);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        _ = Source.GetKeysAsync("key-1", cancellation.Token).AsTask();
        var waiting = Source.GetKeysAsync("key-1", CancellationToken.None).AsTask();
        gate.SetResult(StubHttpMessageHandler.Json(CreateKeySet("key-1")));
        var keys = await waiting;

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheMaximumLifetimeIsUnbounded_KeepsTheCopyAndDoesNotOverflow()
    {
        Settings.MaximumLifetime = TimeSpan.MaxValue;
        var response = StubHttpMessageHandler.Json(CreateKeySet("key-1"));
        response.Headers.CacheControl = new CacheControlHeaderValue
        {
            MaxAge = TimeSpan.FromSeconds(922337203685),
        };
        DefaultStub.Enqueue(response);

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromDays(365));
        var keys = await Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheStaleLifetimeIsUnbounded_AnswersWithTheLastGoodSetAfterAFailedRefresh()
    {
        Settings.StaleLifetime = TimeSpan.MaxValue;
        EnqueueKeySet("key-1");
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var afterFailure = await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(10));
        var withinCooldown = await Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], afterFailure.Select(key => key.KeyId));
        Assert.Equal(["key-1"], withinCooldown.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheAddressIsHttp_ThrowsAddressRefusedWithoutARequest()
    {
        var source = CreateSource("http://issuer.example/jwks");

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetKeysAsync("key-1", CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Empty(DefaultStub.Requests);
        Assert.Empty(PrivateStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRefreshFailsWithinTheStaleLifetime_LogsOneWarningWithoutTheQuery()
    {
        var source = CreateSource("https://issuer.example/jwks?tenant=1");
        EnqueueKeySet("key-1");
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        await source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(119));
        await source.GetKeysAsync("key-1", CancellationToken.None);
        await source.GetKeysAsync("key-1", CancellationToken.None);

        var record = Assert.Single(SourceLogger.Collector.GetSnapshot());
        Assert.Equal(LogLevel.Warning, record.Level);
        Assert.Equal(1002, record.Id.Id);
        Assert.Contains("https://issuer.example/jwks", record.Message);
        Assert.Contains(DiscoveryFailureCodes.FetchFailed, record.Message);
        Assert.DoesNotContain("tenant", record.Message);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheFirstFetchFails_LogsOneErrorWithoutTheQuery()
    {
        var source = CreateSource("https://issuer.example/jwks?tenant=1");
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetKeysAsync("key-1", CancellationToken.None)
        );
        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetKeysAsync("key-1", CancellationToken.None)
        );

        var record = Assert.Single(SourceLogger.Collector.GetSnapshot());
        Assert.Equal(LogLevel.Error, record.Level);
        Assert.Equal(1003, record.Id.Id);
        Assert.IsType<DiscoveryException>(record.Exception);
        Assert.DoesNotContain("tenant", record.Message);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRefreshForAnUnknownKeyIdFailsWhileTheCopyIsFresh_AnswersWithTheCopy()
    {
        EnqueueKeySet("key-1");
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(30));
        var keys = await Source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
        var record = Assert.Single(SourceLogger.Collector.GetSnapshot());
        Assert.Equal(1002, record.Id.Id);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheStaleLifetimeIsZeroAndTheRefreshFails_ThrowsOnceTheCopyExpires()
    {
        Settings.StaleLifetime = TimeSpan.Zero;
        EnqueueKeySet("key-1");
        EnqueueStatus(HttpStatusCode.ServiceUnavailable);

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var exception = await GetKeysFailureAsync("key-1", CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
    }

    #endregion
}
