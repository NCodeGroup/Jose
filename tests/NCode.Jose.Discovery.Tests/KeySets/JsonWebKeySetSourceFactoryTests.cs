// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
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
/// Provides unit tests for the <see cref="JsonWebKeySetSourceFactory"/> class.
/// </summary>
public class JsonWebKeySetSourceFactoryTests : IAsyncLifetime
{
    private const string KeySetAddress = "https://keys.example/jwks";

    private StubHttpMessageHandler DefaultStub { get; } = new();
    private StubHttpMessageHandler PrivateStub { get; } = new();
    private ServiceProvider Services { get; }
    private JsonWebKeySetSourceFactory Factory { get; }

    public JsonWebKeySetSourceFactoryTests()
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

        var time = new FakeTimeProvider(DiscoveryTestHost.StartTime);
        var optionsAccessor = new OptionsWrapper<DiscoveryOptions>(new DiscoveryOptions());
        var httpClientFactory = Services.GetRequiredService<IHttpClientFactory>();
        var fetcher = new DocumentFetcher(httpClientFactory, optionsAccessor, time);

        var projectionCatalog = Services.GetRequiredService<IJsonWebKeyProjectionCatalog>();
        var keyTypeCatalog = Services.GetRequiredService<ISecretKeyTypeCatalog>();
        var reader = new JsonWebKeySetReader(
            projectionCatalog,
            keyTypeCatalog,
            NullLogger<JsonWebKeySetReader>.Instance
        );

        Factory = new JsonWebKeySetSourceFactory(
            fetcher,
            reader,
            optionsAccessor,
            time,
            NullLogger<DefaultJsonWebKeySetSource>.Instance,
            new DiscoveryMetrics(meterFactory: null)
        );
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

    #region Create Tests

    [Fact]
    public async Task Create_WhenGivenAnAddress_ReturnsASourceThatFetchesIt()
    {
        var keySet = DiscoveryTestKeys.CreateKeySet(
            Services,
            [DiscoveryTestKeys.CreateSigningKey(Services, "key-1")]
        );
        DefaultStub.Enqueue(StubHttpMessageHandler.Json(keySet));
        var source = Factory.Create(new JsonWebKeySetSourceOptions { Address = KeySetAddress });

        var keys = await source.GetKeysAsync("key-1", CancellationToken.None);

        Assert.Equal(["key-1"], keys.Select(key => key.KeyId));
        var request = Assert.Single(DefaultStub.Requests);
        Assert.Equal(KeySetAddress, request.RequestUri?.OriginalString);
    }

    [Fact]
    public async Task Create_WhenThePrivateNetworkIsAllowed_ReturnsASourceThatFetchesThroughItsClient()
    {
        PrivateStub.Enqueue(StubHttpMessageHandler.Json("""{"keys":[]}"""));
        var source = Factory.Create(
            new JsonWebKeySetSourceOptions { Address = KeySetAddress, AllowPrivateNetwork = true }
        );

        var keys = await source.GetKeysAsync(null, CancellationToken.None);

        Assert.Empty(keys);
        Assert.Single(PrivateStub.Requests);
        Assert.Empty(DefaultStub.Requests);
    }

    [Fact]
    public void Create_WhenCalledTwice_ReturnsTwoSources()
    {
        var sourceOptions = new JsonWebKeySetSourceOptions { Address = KeySetAddress };

        var first = Factory.Create(sourceOptions);
        var second = Factory.Create(sourceOptions);

        Assert.NotSame(first, second);
    }

    #endregion
}
