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
/// Provides unit tests for the <see cref="DefaultStatusListTokenResolver"/> class.
/// </summary>
public class DefaultStatusListTokenResolverTests : IAsyncLifetime
{
    /// <summary>
    /// The instant the fake clock starts at.
    /// </summary>
    private static DateTimeOffset Start { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Gets the options of the resolver under test.
    /// </summary>
    private StatusListTokenResolverOptions ListOptions { get; } = new();

    /// <summary>
    /// Gets the fake clock the tests advance.
    /// </summary>
    private FakeTimeProvider Time { get; } = new(Start);

    /// <summary>
    /// Gets the handler that answers the fetches.
    /// </summary>
    private StubHttpMessageHandler Stub { get; } = new();

    /// <summary>
    /// Gets the service provider that the test owns and disposes.
    /// </summary>
    private ServiceProvider Services { get; }

    /// <summary>
    /// Gets the fetcher over the stub handler.
    /// </summary>
    private DocumentFetcher Fetcher { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultStatusListTokenResolverTests"/> class over a stub handler.
    /// </summary>
    public DefaultStatusListTokenResolverTests()
    {
        var services = new ServiceCollection();
        services.AddMetrics();
        services
            .AddHttpClient(DiscoveryHttpClientNames.StatusList)
            .ConfigurePrimaryHttpMessageHandler(() => Stub);
        Services = services.BuildServiceProvider();

        var factory = Services.GetRequiredService<IHttpClientFactory>();
        var discoveryOptions = new OptionsWrapper<DiscoveryOptions>(new DiscoveryOptions());
        Fetcher = new DocumentFetcher(factory, discoveryOptions, Time);
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        await Services.DisposeAsync();
        Stub.Dispose();
    }

    /// <summary>
    /// Creates a JWT status list token that states the given ttl, in seconds, and an exp far ahead.
    /// </summary>
    /// <param name="ttl">The ttl, in seconds.</param>
    /// <returns>The bytes of the token.</returns>
    private static byte[] JwtWithTtl(int ttl) =>
        StatusListTestTokens.Jwt($$"""{"exp":1900000000,"ttl":{{ttl}}}""");

    /// <summary>
    /// Creates the resolver under test over the stub handler.
    /// </summary>
    /// <returns>The resolver.</returns>
    private DefaultStatusListTokenResolver CreateResolver()
    {
        var meterFactory = Services.GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>();
        var options = new OptionsWrapper<StatusListTokenResolverOptions>(ListOptions);
        var metrics = new DiscoveryMetrics(meterFactory);
        var sourceFactory = new StatusListTokenSourceFactory(
            Fetcher,
            options,
            Time,
            NullLogger<StatusListTokenSource>.Instance,
            metrics
        );
        return new DefaultStatusListTokenResolver(sourceFactory, options, Time, metrics);
    }

    #region ResolveAsync Tests

    [Fact]
    public async Task ResolveAsync_WhenTheMediaTypeIsNotAStatusListType_ThrowsArgumentException()
    {
        var resolver = CreateResolver();

        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await resolver.ResolveAsync(
                "https://issuer.example/statuslists/1",
                "application/jwt",
                CancellationToken.None
            )
        );

        Assert.Equal("mediaType", exception.ParamName);
        Assert.Empty(Stub.Requests);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ResolveAsync_WhenTheUriIsNullOrEmpty_ThrowsArgumentException(string? uri)
    {
        var resolver = CreateResolver();

        var exception = await Assert.ThrowsAnyAsync<ArgumentException>(async () =>
            await resolver.ResolveAsync(uri!, StatusListToken.JwtMediaType, CancellationToken.None)
        );

        Assert.Equal("uri", exception.ParamName);
        Assert.Empty(Stub.Requests);
    }

    [Fact]
    public async Task ResolveAsync_WhenTheMediaTypeIsNull_ThrowsArgumentNullException()
    {
        var resolver = CreateResolver();

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await resolver.ResolveAsync(
                "https://issuer.example/statuslists/1",
                null!,
                CancellationToken.None
            )
        );

        Assert.Equal("mediaType", exception.ParamName);
        Assert.Empty(Stub.Requests);
    }

    [Theory]
    [InlineData("http://issuer.example/statuslists/1")]
    [InlineData("https://user@issuer.example/statuslists/1")]
    [InlineData("/statuslists/1")]
    public async Task ResolveAsync_WhenTheUriIsNotAnAcceptableAddress_ThrowsAddressRefused(
        string uri
    )
    {
        var resolver = CreateResolver();

        var exception = await Assert.ThrowsAsync<DiscoveryException>(async () =>
            await resolver.ResolveAsync(uri, StatusListToken.JwtMediaType, CancellationToken.None)
        );

        Assert.Equal(DiscoveryFailureCodes.AddressRefused, exception.FailureCode);
        Assert.Empty(Stub.Requests);
    }

    [Fact]
    public async Task ResolveAsync_WhenTheSameUriIsAskedTwice_SendsOneRequest()
    {
        const string uri = "https://issuer.example/statuslists/1";
        var jwt = JwtWithTtl(300);
        Stub.Enqueue(StatusListTestTokens.Response(jwt, StatusListToken.JwtMediaType));
        var resolver = CreateResolver();

        var first = await resolver.ResolveAsync(
            uri,
            StatusListToken.JwtMediaType,
            CancellationToken.None
        );
        var second = await resolver.ResolveAsync(
            uri,
            StatusListToken.JwtMediaType,
            CancellationToken.None
        );

        Assert.Equal(jwt, first.ToArray());
        Assert.Equal(jwt, second.ToArray());
        Assert.Single(Stub.Requests);
    }

    [Fact]
    public async Task ResolveAsync_WhenTheMediaTypesDiffer_SendsOneRequestForEachWithItsAcceptHeader()
    {
        const string uri = "https://issuer.example/statuslists/1";
        var jwt = JwtWithTtl(300);
        var cwt = StatusListTestTokens.Cwt(
            writer =>
            {
                writer.WriteStartMap(2);
                writer.WriteInt32(4);
                writer.WriteUInt64(1900000000);
                writer.WriteInt32(65534);
                writer.WriteInt32(300);
                writer.WriteEndMap();
            },
            61,
            18
        );
        Stub.Enqueue(StatusListTestTokens.Response(jwt, StatusListToken.JwtMediaType));
        Stub.Enqueue(StatusListTestTokens.Response(cwt, StatusListToken.CwtMediaType));
        var resolver = CreateResolver();

        await resolver.ResolveAsync(uri, StatusListToken.JwtMediaType, CancellationToken.None);
        await resolver.ResolveAsync(uri, StatusListToken.CwtMediaType, CancellationToken.None);

        Assert.Equal(2, Stub.Requests.Count);
        Assert.Contains(Stub.Requests[0].Headers.Accept, header =>
            header.MediaType == StatusListToken.JwtMediaType
        );
        Assert.Contains(Stub.Requests[1].Headers.Accept, header =>
            header.MediaType == StatusListToken.CwtMediaType
        );
    }

    [Fact]
    public async Task ResolveAsync_WhenTheLimitIsReached_DropsTheSourceThatEndsSoonest()
    {
        ListOptions.MaxCachedTokens = 2;
        Stub.Enqueue(StatusListTestTokens.Response(JwtWithTtl(120), StatusListToken.JwtMediaType));
        Stub.Enqueue(StatusListTestTokens.Response(JwtWithTtl(300), StatusListToken.JwtMediaType));
        Stub.Enqueue(StatusListTestTokens.Response(JwtWithTtl(300), StatusListToken.JwtMediaType));
        Stub.Enqueue(StatusListTestTokens.Response(JwtWithTtl(300), StatusListToken.JwtMediaType));
        var resolver = CreateResolver();

        foreach (var name in new[] { "a", "b", "c", "b", "a" })
        {
            var uri = $"https://issuer.example/statuslists/{name}";
            await resolver.ResolveAsync(uri, StatusListToken.JwtMediaType, CancellationToken.None);
        }

        var paths = Stub.Requests.Select(request => request.RequestUri!.AbsolutePath).ToArray();
        Assert.Equal(
            ["/statuslists/a", "/statuslists/b", "/statuslists/c", "/statuslists/a"],
            paths
        );
    }

    #endregion
}
