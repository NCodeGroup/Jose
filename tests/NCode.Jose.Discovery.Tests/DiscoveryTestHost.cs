// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NCode.Jose.StatusLists;
using NCode.Jwt;
using NCode.Secrets;

namespace NCode.Jose.Discovery.Tests;

/// <summary>
/// The real composition the discovery tests run against: the Secrets, JOSE, JWT and discovery libraries with one named
/// source, over a fake clock and, by default, a stub in place of the network.
/// </summary>
public sealed class DiscoveryTestHost : IAsyncDisposable
{
    public const string SourceName = "issuer";

    public const string Address = "https://issuer.example/jwks";

    public const string MetadataSourceName = "provider";

    public const string Issuer = "https://issuer.example";

    public static DateTimeOffset StartTime { get; } = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    public DiscoveryTestHost(
        string address = Address,
        bool allowPrivateNetwork = false,
        bool useStub = true,
        Action<DiscoveryOptions>? configureOptions = null,
        Action<ProviderMetadataSourceOptions>? configureMetadataSource = null,
        Action<StatusListTokenResolverOptions>? configureStatusLists = null,
        Action<ProviderMetadataSourceResolverOptions>? configureResolver = null,
        bool allowLoopbackHttp = false
    )
    {
        TimeProvider = new FakeTimeProvider(StartTime);
        Stub = new StubHttpMessageHandler();

        var serviceCollection = new ServiceCollection();
        serviceCollection.AddLogging();
        serviceCollection.AddMetrics();
        serviceCollection.AddSingleton<TimeProvider>(TimeProvider);

        var jose = serviceCollection.AddSecretsLibrary().AddJoseLibrary();
        jose.AddJwtLibrary();
        var discovery = jose.AddDiscoveryLibrary(options =>
        {
            options.RetryDelay = TimeSpan.Zero;
            configureOptions?.Invoke(options);
        });
        discovery.AddJsonWebKeySetSource(SourceName, options =>
        {
            options.Address = address;
            options.AllowPrivateNetwork = allowPrivateNetwork;
            options.AllowLoopbackHttp = allowLoopbackHttp;
        });
        if (configureMetadataSource is not null)
        {
            discovery.AddProviderMetadataSource(MetadataSourceName, configureMetadataSource);
        }

        if (configureStatusLists is not null)
        {
            discovery.AddStatusListTokenResolver(configureStatusLists);
        }

        if (configureResolver is not null)
        {
            discovery.AddProviderMetadataSourceResolver(configureResolver);
        }

        if (useStub)
        {
            serviceCollection
                .AddHttpClient(DiscoveryHttpClientNames.Default)
                .ConfigurePrimaryHttpMessageHandler(() => Stub);
            serviceCollection
                .AddHttpClient(DiscoveryHttpClientNames.PrivateNetwork)
                .ConfigurePrimaryHttpMessageHandler(() => Stub);
            serviceCollection
                .AddHttpClient(DiscoveryHttpClientNames.StatusList)
                .ConfigurePrimaryHttpMessageHandler(() => Stub);
        }

        Services = serviceCollection.BuildServiceProvider();
    }

    public StubHttpMessageHandler Stub { get; }

    public FakeTimeProvider TimeProvider { get; }

    public ServiceProvider Services { get; }

    public IJsonWebKeySetSource Source =>
        Services.GetRequiredKeyedService<IJsonWebKeySetSource>(SourceName);

    public IProviderMetadataSource MetadataSource =>
        Services.GetRequiredKeyedService<IProviderMetadataSource>(MetadataSourceName);

    /// <summary>
    /// Gets the status list token resolver the host registered.
    /// </summary>
    public IStatusListTokenResolver StatusListResolver =>
        Services.GetRequiredService<IStatusListTokenResolver>();

    /// <summary>
    /// Gets the resolver of the metadata sources of issuers named at run time, which the host registered.
    /// </summary>
    public IProviderMetadataSourceResolver Resolver =>
        Services.GetRequiredService<IProviderMetadataSourceResolver>();

    public IStartupValidator StartupValidator => Services.GetRequiredService<IStartupValidator>();

    public async ValueTask DisposeAsync()
    {
        await Services.DisposeAsync();
        Stub.Dispose();
    }
}
