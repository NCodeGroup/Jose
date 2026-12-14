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
using NCode.Jose.Discovery.Logging;
using NCode.Jose.Discovery.Providers;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.JsonWebKeys;
using NCode.Secrets;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Discovery.Tests.Providers;

/// <summary>
/// Provides unit tests for the <see cref="DefaultProviderMetadataSource"/> class and its cached copy.
/// </summary>
public class DefaultProviderMetadataSourceTests : IAsyncLifetime
{
    private const string Issuer = "https://issuer.example";
    private const string MetadataAddress =
        "https://issuer.example/.well-known/openid-configuration";
    private const string JwksUri = "https://keys.example/jwks";

    private DiscoveryOptions Settings { get; } = new();
    private FakeTimeProvider Time { get; } = new(DiscoveryTestHost.StartTime);
    private FakeLogger<DefaultProviderMetadataSource> SourceLogger { get; } = new();
    private StubHttpMessageHandler DefaultStub { get; } = new();
    private StubHttpMessageHandler PrivateStub { get; } = new();
    private ServiceProvider Services { get; }
    private DefaultProviderMetadataSource Source { get; }

    public DefaultProviderMetadataSourceTests()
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

        Source = CreateSource();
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

    private DefaultProviderMetadataSource CreateSource(
        Action<ProviderMetadataSourceOptions>? configure = null
    )
    {
        var httpClientFactory = Services.GetRequiredService<IHttpClientFactory>();
        var optionsAccessor = new OptionsWrapper<DiscoveryOptions>(Settings);
        var fetcher = new DocumentFetcher(httpClientFactory, optionsAccessor, Time);

        var projectionCatalog = Services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypeCatalog = Services.GetRequiredService<ISecretKeyTypeCatalog>();
        var reader = new JsonWebKeySetReader(
            projectionCatalog,
            keyTypeCatalog,
            NullLogger<JsonWebKeySetReader>.Instance
        );
        var metrics = new DiscoveryMetrics(meterFactory: null);
        var keySetSourceFactory = new JsonWebKeySetSourceFactory(
            fetcher,
            reader,
            optionsAccessor,
            Time,
            NullLogger<DefaultJsonWebKeySetSource>.Instance,
            metrics
        );

        var sourceOptions = new ProviderMetadataSourceOptions { Issuer = Issuer };
        configure?.Invoke(sourceOptions);
        return new DefaultProviderMetadataSource(
            sourceOptions,
            fetcher,
            keySetSourceFactory,
            reader,
            optionsAccessor,
            Time,
            SourceLogger,
            metrics
        );
    }

    private static HttpResponseMessage CreateMetadata(
        string issuer = Issuer,
        string jwksUri = JwksUri
    )
    {
        return StubHttpMessageHandler.Json(
            $$"""{"issuer":"{{issuer}}","jwks_uri":"{{jwksUri}}"}""",
            "application/json"
        );
    }

    /// <summary>
    /// Creates a JWT VC Issuer Metadata document whose <c>jwks</c> holds a signing key for each identifier.
    /// </summary>
    /// <param name="keyIds">The <c>kid</c> of each key.</param>
    /// <returns>The response that carries the document.</returns>
    private HttpResponseMessage CreateJwtVcIssuerMetadata(params string[] keyIds)
    {
        var keys = keyIds.Select(keyId => DiscoveryTestKeys.CreateSigningKey(Services, keyId));
        var keySet = DiscoveryTestKeys.CreateKeySet(Services, keys);
        return StubHttpMessageHandler.Json(
            $$"""{"issuer":"{{Issuer}}","jwks":{{keySet}}}""",
            "application/json"
        );
    }

    /// <summary>
    /// Creates a JWT VC Issuer Metadata document whose <c>jwks</c> holds a signing key and a symmetric key, whose
    /// <c>k</c> is private key material.
    /// </summary>
    /// <param name="keyId">The <c>kid</c> of the signing key.</param>
    /// <returns>The response that carries the document.</returns>
    private HttpResponseMessage CreateJwtVcIssuerMetadataWithAPrivateKey(string keyId)
    {
        var key = DiscoveryTestKeys.CreateSigningKey(Services, keyId);
        var keySet = DiscoveryTestKeys
            .CreateKeySet(Services, key)
            .Replace("]}", """,{"kty":"oct","k":"c2VjcmV0"}]}""");
        return StubHttpMessageHandler.Json(
            $$"""{"issuer":"{{Issuer}}","jwks":{{keySet}}}""",
            "application/json"
        );
    }

    private static void EnqueueStatus(StubHttpMessageHandler stub, HttpStatusCode status)
    {
        stub.Enqueue(new HttpResponseMessage(status));
    }

    private HttpResponseMessage CreateKeySetResponse(params string[] keyIds)
    {
        var keys = keyIds.Select(keyId => DiscoveryTestKeys.CreateSigningKey(Services, keyId));
        return StubHttpMessageHandler.Json(DiscoveryTestKeys.CreateKeySet(Services, keys));
    }

    private async ValueTask<DiscoveryException> GetMetadataFailureAsync(
        CancellationToken cancellationToken
    )
    {
        return await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Source.GetMetadataAsync(cancellationToken)
        );
    }

    #region GetMetadataAsync Tests

    [Theory]
    [InlineData(
        ProviderMetadataKinds.OpenIdConfiguration,
        "https://issuer.example/tenant",
        "https://issuer.example/tenant/.well-known/openid-configuration"
    )]
    [InlineData(
        ProviderMetadataKinds.OAuthAuthorizationServer,
        "https://issuer.example/tenant",
        "https://issuer.example/.well-known/oauth-authorization-server/tenant"
    )]
    [InlineData(
        ProviderMetadataKinds.JwtVcIssuer,
        "https://issuer.example/tenant",
        "https://issuer.example/.well-known/jwt-vc-issuer/tenant"
    )]
    public async Task GetMetadataAsync_WhenTheIssuerHasAPath_RequestsTheAddressOfTheKind(
        string kind,
        string issuer,
        string expectedAddress
    )
    {
        var source = CreateSource(sourceOptions =>
        {
            sourceOptions.Issuer = issuer;
            sourceOptions.Kind = kind;
        });
        DefaultStub.Enqueue(CreateMetadata(issuer));

        var metadata = await source.GetMetadataAsync(CancellationToken.None);

        Assert.Equal(issuer, metadata.Issuer);
        var request = Assert.Single(DefaultStub.Requests);
        Assert.Equal(expectedAddress, request.RequestUri?.OriginalString);
        var accept = Assert.Single(request.Headers.Accept);
        Assert.Equal("application/json", accept.MediaType);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheMetadataAddressIsSet_RequestsIt()
    {
        var source = CreateSource(sourceOptions =>
            sourceOptions.MetadataAddress = "https://metadata.example/issuer.json"
        );
        DefaultStub.Enqueue(CreateMetadata());

        await source.GetMetadataAsync(CancellationToken.None);

        var request = Assert.Single(DefaultStub.Requests);
        Assert.Equal("https://metadata.example/issuer.json", request.RequestUri?.OriginalString);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheDocumentNamesAnotherIssuer_ThrowsIssuerMismatch()
    {
        DefaultStub.Enqueue(CreateMetadata("https://issuer.example/"));

        var exception = await GetMetadataFailureAsync(CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.IssuerMismatch, exception.FailureCode);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheIssuerIsHttp_ThrowsAddressRefusedWithoutARequest()
    {
        var source = CreateSource(sourceOptions => sourceOptions.Issuer = "http://issuer.example");

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetMetadataAsync(CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Equal("http://issuer.example", source.Issuer);
        Assert.Empty(DefaultStub.Requests);
        Assert.Empty(PrivateStub.Requests);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheCopyIsFresh_AnswersFromItWithOneRequest()
    {
        DefaultStub.Enqueue(CreateMetadata());

        var first = await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(59));
        var second = await Source.GetMetadataAsync(CancellationToken.None);

        Assert.Same(first, second);
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheCopyHasExpired_FetchesAgain()
    {
        DefaultStub.Enqueue(CreateMetadata());
        DefaultStub.Enqueue(CreateMetadata(jwksUri: "https://keys.example/rotated"));

        await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var metadata = await Source.GetMetadataAsync(CancellationToken.None);

        Assert.Equal("https://keys.example/rotated", metadata.JwksUri?.OriginalString);
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheRefreshFailsWithinTheStaleLifetime_AnswersWithTheLastGoodCopy()
    {
        DefaultStub.Enqueue(CreateMetadata());
        EnqueueStatus(DefaultStub, HttpStatusCode.ServiceUnavailable);
        EnqueueStatus(DefaultStub, HttpStatusCode.ServiceUnavailable);

        var first = await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var afterOneHour = await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(59));
        var afterOneHourFiftyNine = await Source.GetMetadataAsync(CancellationToken.None);

        Assert.Same(first, afterOneHour);
        Assert.Same(first, afterOneHourFiftyNine);
        Assert.Equal(3, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheRefreshFailsAfterTheStaleLifetime_ThrowsFetchFailed()
    {
        DefaultStub.Enqueue(CreateMetadata());
        EnqueueStatus(DefaultStub, HttpStatusCode.ServiceUnavailable);

        await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(2));
        var exception = await GetMetadataFailureAsync(CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, exception.FailureCode);
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheRefreshFailsWithinTheStaleLifetime_LogsOneWarning()
    {
        DefaultStub.Enqueue(CreateMetadata());
        EnqueueStatus(DefaultStub, HttpStatusCode.ServiceUnavailable);

        await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(119));
        await Source.GetMetadataAsync(CancellationToken.None);
        await Source.GetMetadataAsync(CancellationToken.None);

        var record = Assert.Single(SourceLogger.Collector.GetSnapshot());
        Assert.Equal(LogLevel.Warning, record.Level);
        Assert.Equal(EventIds.StaleMetadataServed, record.Id.Id);
        Assert.Contains(DiscoveryFailureCodes.FetchFailed, record.Message);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheRefreshFailsAfterTheStaleLifetime_LogsOneError()
    {
        DefaultStub.Enqueue(CreateMetadata());
        EnqueueStatus(DefaultStub, HttpStatusCode.ServiceUnavailable);

        await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(2));
        await GetMetadataFailureAsync(CancellationToken.None);

        var record = Assert.Single(SourceLogger.Collector.GetSnapshot());
        Assert.Equal(LogLevel.Error, record.Level);
        Assert.Equal(EventIds.MetadataFetchFailed, record.Id.Id);
        Assert.IsType<DiscoveryException>(record.Exception);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheFirstFetchFailed_RemembersTheFailureUntilTheCooldownPasses()
    {
        EnqueueStatus(DefaultStub, HttpStatusCode.NotFound);
        DefaultStub.Enqueue(CreateMetadata());

        var first = await GetMetadataFailureAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(29));
        var second = await GetMetadataFailureAsync(CancellationToken.None);
        Assert.Single(DefaultStub.Requests);
        Time.Advance(TimeSpan.FromSeconds(1));
        var metadata = await Source.GetMetadataAsync(CancellationToken.None);

        Assert.Equal(DiscoveryFailureCodes.FetchFailed, first.FailureCode);
        Assert.Equal(DiscoveryFailureCodes.FetchFailed, second.FailureCode);
        Assert.Equal(Issuer, metadata.Issuer);
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheServerConfirmsTheCopy_KeepsItForAnotherLifetime()
    {
        var response = CreateMetadata();
        response.Headers.ETag = new EntityTagHeaderValue("\"v1\"");
        DefaultStub.Enqueue(response);
        EnqueueStatus(DefaultStub, HttpStatusCode.NotModified);

        var first = await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var second = await Source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromMinutes(59));
        var third = await Source.GetMetadataAsync(CancellationToken.None);

        Assert.Same(first, second);
        Assert.Same(first, third);
        Assert.Equal(2, DefaultStub.Requests.Count);
        Assert.Equal("\"v1\"", DefaultStub.Requests[1].Headers.IfNoneMatch.ToString());
    }

    [Fact]
    public async Task GetMetadataAsync_WhenCallersOverlap_ShareOneFetch()
    {
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        DefaultStub.Enqueue((_, _) => gate.Task);

        var first = Source.GetMetadataAsync(CancellationToken.None).AsTask();
        var second = Source.GetMetadataAsync(CancellationToken.None).AsTask();
        gate.SetResult(CreateMetadata());
        var firstMetadata = await first;
        var secondMetadata = await second;

        Assert.Same(firstMetadata, secondMetadata);
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenOneOverlappingCallerIsCancelled_TheOtherStillGetsTheMetadata()
    {
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        DefaultStub.Enqueue((_, _) => gate.Task);
        using var cancellation = new CancellationTokenSource();

        var cancelled = Source.GetMetadataAsync(cancellation.Token).AsTask();
        var waiting = Source.GetMetadataAsync(CancellationToken.None).AsTask();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        gate.SetResult(CreateMetadata());
        var metadata = await waiting;

        Assert.Equal(Issuer, metadata.Issuer);
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenTheCallersTokenIsAlreadyCancelled_ThrowsOperationCanceled()
    {
        var gate = new TaskCompletionSource<HttpResponseMessage>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        DefaultStub.Enqueue((_, _) => gate.Task);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await Source.GetMetadataAsync(cancellation.Token)
        );
    }

    [Fact]
    public async Task GetMetadataAsync_WhenARefreshWasRefusedForAPrivateKeyWithinTheCooldown_ThrowsWithoutTheDroppedCopy()
    {
        var source = CreateSource(sourceOptions =>
            sourceOptions.Kind = ProviderMetadataKinds.JwtVcIssuer
        );
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadata("key-1"));
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadataWithAPrivateKey("key-1"));

        await source.GetMetadataAsync(CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetMetadataAsync(CancellationToken.None)
        );
        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetMetadataAsync(CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetMetadataAsync_WhenThePrivateNetworkIsAllowed_RequestsThroughItsClient()
    {
        var source = CreateSource(sourceOptions => sourceOptions.AllowPrivateNetwork = true);
        PrivateStub.Enqueue(CreateMetadata());

        await source.GetMetadataAsync(CancellationToken.None);

        Assert.Single(PrivateStub.Requests);
        Assert.Empty(DefaultStub.Requests);
    }

    #endregion

    #region GetKeysAsync Tests

    [Fact]
    public async Task GetKeysAsync_WhenAJwtVcIssuerDocumentHoldsJwks_ReturnsItsKeysWithoutAnotherRequest()
    {
        var source = CreateSource(sourceOptions =>
            sourceOptions.Kind = ProviderMetadataKinds.JwtVcIssuer
        );
        var key = DiscoveryTestKeys.CreateSigningKey(Services, "key-1");
        var keySet = DiscoveryTestKeys.CreateKeySet(Services, key);
        DefaultStub.Enqueue(
            StubHttpMessageHandler.Json(
                $$"""{"issuer":"{{Issuer}}","jwks":{{keySet}}}""",
                "application/json"
            )
        );

        var keys = await source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(found => found.KeyId));
        var request = Assert.Single(DefaultStub.Requests);
        Assert.Equal(
            "https://issuer.example/.well-known/jwt-vc-issuer",
            request.RequestUri?.OriginalString
        );
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheJwksLacksTheKeyIdAfterTheCooldown_FetchesTheDocumentAgain()
    {
        var source = CreateSource(sourceOptions =>
            sourceOptions.Kind = ProviderMetadataKinds.JwtVcIssuer
        );
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadata("key-1"));
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadata("key-1", "key-2"));

        await source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(Settings.RefreshCooldown);
        var keys = await source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-1", "key-2"], keys.Select(found => found.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheJwksLacksTheKeyIdAgainWithinTheCooldown_DoesNotFetchAThirdTime()
    {
        var source = CreateSource(sourceOptions =>
            sourceOptions.Kind = ProviderMetadataKinds.JwtVcIssuer
        );
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadata("key-1"));
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadata("key-1"));

        await source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(Settings.RefreshCooldown);
        await source.GetKeysAsync("key-2", CancellationToken.None);
        Time.Advance(Settings.RefreshCooldown - TimeSpan.FromSeconds(1));
        var keys = await source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(found => found.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheJwksHoldsTheKeyId_AnswersFromTheCopy()
    {
        var source = CreateSource(sourceOptions =>
            sourceOptions.Kind = ProviderMetadataKinds.JwtVcIssuer
        );
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadata("key-1"));

        await source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(Settings.RefreshCooldown);
        var keys = await source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(found => found.KeyId));
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheMetadataNamesAJwksUri_ReturnsTheKeysOfThatSet()
    {
        DefaultStub.Enqueue(CreateMetadata());
        DefaultStub.Enqueue(CreateKeySetResponse("key-1"));

        var keys = await Source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Equal(2, DefaultStub.Requests.Count);
        Assert.Equal(MetadataAddress, DefaultStub.Requests[0].RequestUri?.OriginalString);
        Assert.Equal(JwksUri, DefaultStub.Requests[1].RequestUri?.OriginalString);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheMetadataNamesNoJwksUri_ThrowsDocumentInvalid()
    {
        DefaultStub.Enqueue(
            StubHttpMessageHandler.Json($$"""{"issuer":"{{Issuer}}"}""", "application/json")
        );

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await Source.GetKeysAsync("key-1", CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.DocumentInvalid, exception.FailureCode);
        Assert.Contains("'jwks_uri'", exception.Message);
        Assert.Single(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheIssuerIsHttp_ThrowsAddressRefusedWithoutARequest()
    {
        var source = CreateSource(sourceOptions => sourceOptions.Issuer = "http://issuer.example");

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetKeysAsync("key-1", CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Empty(DefaultStub.Requests);
        Assert.Empty(PrivateStub.Requests);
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
    public async Task GetKeysAsync_WhenTheKeyIdIsUnknown_RefreshesTheSetButNotTheMetadata()
    {
        DefaultStub.Enqueue(CreateMetadata());
        DefaultStub.Enqueue(CreateKeySetResponse("key-1"));
        DefaultStub.Enqueue(CreateKeySetResponse("key-1", "key-2"));

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromSeconds(30));
        var keys = await Source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-1", "key-2"], keys.Select(key => key.KeyId));
        Assert.Equal(3, DefaultStub.Requests.Count);
        Assert.Equal(MetadataAddress, DefaultStub.Requests[0].RequestUri?.OriginalString);
        Assert.Equal(JwksUri, DefaultStub.Requests[1].RequestUri?.OriginalString);
        Assert.Equal(JwksUri, DefaultStub.Requests[2].RequestUri?.OriginalString);
    }

    [Fact]
    public async Task GetKeysAsync_WhenARefreshedDocumentNamesAnotherJwksUri_FetchesTheNewSet()
    {
        DefaultStub.Enqueue(CreateMetadata());
        DefaultStub.Enqueue(CreateKeySetResponse("key-1"));
        DefaultStub.Enqueue(CreateMetadata(jwksUri: "https://keys.example/rotated"));
        DefaultStub.Enqueue(CreateKeySetResponse("key-2"));

        await Source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var keys = await Source.GetKeysAsync("key-2", CancellationToken.None);

        Assert.Equal(["key-2"], keys.Select(key => key.KeyId));
        Assert.Equal(4, DefaultStub.Requests.Count);
        Assert.Equal(
            "https://keys.example/rotated",
            DefaultStub.Requests[3].RequestUri?.OriginalString
        );
    }

    [Fact]
    public async Task GetKeysAsync_WhenThePrivateNetworkIsAllowed_RequestsBothDocumentsThroughItsClient()
    {
        var source = CreateSource(sourceOptions => sourceOptions.AllowPrivateNetwork = true);
        PrivateStub.Enqueue(CreateMetadata());
        PrivateStub.Enqueue(CreateKeySetResponse("key-1"));

        var keys = await source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        Assert.Equal(2, PrivateStub.Requests.Count);
        Assert.Empty(DefaultStub.Requests);
    }

    [Fact]
    public async Task GetKeysAsync_WhenTheRefreshedJwksHoldsAPrivateKey_ThrowsWithoutTheDroppedCopy()
    {
        var source = CreateSource(sourceOptions =>
            sourceOptions.Kind = ProviderMetadataKinds.JwtVcIssuer
        );
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadata("key-1"));
        DefaultStub.Enqueue(CreateJwtVcIssuerMetadataWithAPrivateKey("key-1"));

        await source.GetKeysAsync("key-1", CancellationToken.None);
        Time.Advance(TimeSpan.FromHours(1));
        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await source.GetKeysAsync("key-1", CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.PrivateKeyRefused, exception.FailureCode);
    }

    #endregion
}
