// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.KeySets;
using NCode.Jose.Discovery.Options;
using NCode.Jose.Discovery.Telemetry;
using NCode.Jose.Discovery.Transport;
using NCode.Registration;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides extension methods for <see cref="IServiceBuilder{TMarker}"/> to register the discovery library: the
/// <see cref="DiscoveryOptions"/>, the document fetcher, the key set reader and the named <c>HttpClient</c> instances
/// that apply the transport policy.
/// </summary>
// See ADR-1614.
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The <see cref="IServiceBuilder{T}"/> of the <see cref="JoseLibrary"/>, whose key types and
    /// key projections the key set reader uses.</param>
    extension(IServiceBuilder<JoseLibrary> builder)
    {
        /// <summary>
        /// Registers the discovery services with the default <see cref="DiscoveryOptions"/>.
        /// </summary>
        /// <returns>The <see cref="IServiceBuilder{T}"/> of the <see cref="DiscoveryLibrary"/>.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddDiscoveryLibrary() =>
            builder.AddDiscoveryLibrary(static _ => { });

        /// <summary>
        /// Registers the discovery services: the document fetcher, the key set reader and the three named
        /// <c>HttpClient</c> instances in <see cref="DiscoveryHttpClientNames"/>, with the
        /// <see cref="DiscoveryOptions"/> the callback configures, validated when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the <see cref="DiscoveryOptions"/>.</param>
        /// <returns>The <see cref="IServiceBuilder{T}"/> of the <see cref="DiscoveryLibrary"/>.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddDiscoveryLibrary(
            Action<DiscoveryOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;
            var newBuilder = builder.NewBuilder<DiscoveryLibrary>();

            serviceCollection
                .AddOptions<DiscoveryOptions>()
                .Configure(configureOptions)
                .ValidateOnStart();
            var discoveryValidator = ServiceDescriptor.Singleton<
                IValidateOptions<DiscoveryOptions>,
                DiscoveryOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(discoveryValidator);
            var sourceValidator = ServiceDescriptor.Singleton<
                IValidateOptions<JsonWebKeySetSourceOptions>,
                JsonWebKeySetSourceOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(sourceValidator);
            var providerValidator = ServiceDescriptor.Singleton<
                IValidateOptions<ProviderMetadataSourceOptions>,
                ProviderMetadataSourceOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(providerValidator);

            serviceCollection.TryAddSingleton(TimeProvider.System);

            // Each fetch's duration and span and each lookup's count, through the host's meter factory when it
            // registers one (ADR-1635).
            serviceCollection.TryAddSingleton(static serviceProvider =>
            {
                var meterFactory = serviceProvider.GetService<IMeterFactory>();
                return new DiscoveryMetrics(meterFactory);
            });

            serviceCollection.TryAddSingleton<DocumentFetcher>();
            serviceCollection.TryAddSingleton<JsonWebKeySetReader>();
            serviceCollection.TryAddSingleton<JsonWebKeySetSourceFactory>();

            AddClient(serviceCollection, DiscoveryHttpClientNames.Default, false);
            AddClient(serviceCollection, DiscoveryHttpClientNames.PrivateNetwork, true);
            AddClient(serviceCollection, DiscoveryHttpClientNames.StatusList, false);

            return newBuilder;
        }
    }

    /// <summary>
    /// Registers a named <c>HttpClient</c> whose primary handler connects only to vetted addresses and whose requests
    /// pass through the resilience pipeline.
    /// </summary>
    /// <param name="serviceCollection">The services to register the client in.</param>
    /// <param name="name">The name of the client, from <see cref="DiscoveryHttpClientNames"/>.</param>
    /// <param name="allowPrivateNetwork">
    /// <see langword="true"/> to let the client reach loopback and private addresses.
    /// </param>
    private static void AddClient(
        IServiceCollection serviceCollection,
        string name,
        bool allowPrivateNetwork
    )
    {
        serviceCollection
            .AddHttpClient(name)
            .ConfigureHttpClient(static client => client.Timeout = Timeout.InfiniteTimeSpan)
            .ConfigurePrimaryHttpMessageHandler(() =>
            {
                var handler = DiscoveryPrimaryHandler.Create(allowPrivateNetwork);
                return handler;
            })
            .AddHttpMessageHandler(services =>
            {
                var optionsAccessor = services.GetRequiredService<IOptions<DiscoveryOptions>>();
                var options = optionsAccessor.Value;
                var timeProvider = services.GetRequiredService<TimeProvider>();
                var pipeline = DiscoveryPipeline.Create(options, timeProvider);
                var handler = new DiscoveryResilienceHandler(pipeline);
                return handler;
            });
    }
}
