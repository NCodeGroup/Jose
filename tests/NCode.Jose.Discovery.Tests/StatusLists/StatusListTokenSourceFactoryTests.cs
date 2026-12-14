// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.Discovery.StatusLists;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Jose.StatusLists;

namespace NCode.Jose.Discovery.Tests.StatusLists;

/// <summary>
/// Provides unit tests for the <see cref="StatusListTokenSourceFactory"/> class.
/// </summary>
public class StatusListTokenSourceFactoryTests : IAsyncLifetime
{
    /// <summary>
    /// The address of the status list token.
    /// </summary>
    private static Uri Address { get; } = new("https://issuer.example/statuslists/1");

    /// <summary>
    /// Gets the handler that answers the fetches.
    /// </summary>
    private StubHttpMessageHandler Stub { get; } = new();

    /// <summary>
    /// Gets the service provider that the test owns and disposes.
    /// </summary>
    private ServiceProvider Services { get; }

    /// <summary>
    /// Gets the factory under test.
    /// </summary>
    private StatusListTokenSourceFactory Factory { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="StatusListTokenSourceFactoryTests"/> class over a stub handler.
    /// </summary>
    public StatusListTokenSourceFactoryTests()
    {
        var services = new ServiceCollection();
        services
            .AddHttpClient(DiscoveryHttpClientNames.StatusList)
            .ConfigurePrimaryHttpMessageHandler(() => Stub);
        Services = services.BuildServiceProvider();

        var time = new FakeTimeProvider(DiscoveryTestHost.StartTime);
        var httpClientFactory = Services.GetRequiredService<IHttpClientFactory>();
        var discoveryOptions = new OptionsWrapper<DiscoveryOptions>(new DiscoveryOptions());
        var fetcher = new DocumentFetcher(httpClientFactory, discoveryOptions, time);

        Factory = new StatusListTokenSourceFactory(
            fetcher,
            new OptionsWrapper<StatusListTokenResolverOptions>(new()),
            time,
            NullLogger<StatusListTokenSource>.Instance,
            new DiscoveryMetrics(meterFactory: null)
        );
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
        Stub.Dispose();
    }

    #region Create Tests

    [Fact]
    public async Task Create_WhenGivenAnAddressAndAMediaType_ReturnsASourceThatFetchesThem()
    {
        var token = StatusListTestTokens.Jwt("""{"exp":1900000000,"ttl":300}""");
        Stub.Enqueue(StatusListTestTokens.Response(token));
        var source = Factory.Create(Address, StatusListToken.JwtMediaType);

        var bytes = await source.GetTokenAsync(CancellationToken.None);

        Assert.Equal(token, bytes.ToArray());
        var request = Assert.Single(Stub.Requests);
        Assert.Equal(Address, request.RequestUri);
        Assert.Contains(request.Headers.Accept, header =>
            header.MediaType == StatusListToken.JwtMediaType
        );
    }

    [Fact]
    public void Create_WhenCalledTwice_ReturnsTwoSources()
    {
        var first = Factory.Create(Address, StatusListToken.JwtMediaType);
        var second = Factory.Create(Address, StatusListToken.JwtMediaType);

        Assert.NotSame(first, second);
    }

    #endregion
}
