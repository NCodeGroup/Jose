// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Providers;
using NCode.Registration;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides extension methods for <see cref="IServiceBuilder{TMarker}"/> to register named provider metadata sources.
/// </summary>
// See ADR-1614 and ADR-1618.
[PublicAPI]
public static class ProviderMetadataSourceRegistration
{
    /// <param name="builder">The <see cref="IServiceBuilder{T}"/> of the <see cref="DiscoveryLibrary"/>.</param>
    extension(IServiceBuilder<DiscoveryLibrary> builder)
    {
        /// <summary>
        /// Registers a named <see cref="IProviderMetadataSource"/> for the metadata of an issuer. Resolve it with
        /// <c>GetRequiredKeyedService&lt;IProviderMetadataSource&gt;(name)</c>. The options are validated when the host
        /// starts.
        /// </summary>
        /// <param name="name">The name of the source, which is also its service key.</param>
        /// <param name="configureOptions">The callback that configures the <see cref="ProviderMetadataSourceOptions"/>
        /// of the source.</param>
        /// <returns>The same <see cref="IServiceBuilder{T}"/>, so more sources can be registered.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddProviderMetadataSource(
            string name,
            Action<ProviderMetadataSourceOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentException.ThrowIfNullOrEmpty(name);
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;

            serviceCollection
                .AddOptions<ProviderMetadataSourceOptions>(name)
                .Configure(configureOptions)
                .ValidateOnStart();
            serviceCollection.TryAddKeyedSingleton<IProviderMetadataSource>(name, CreateSource);

            return builder;
        }
    }

    /// <summary>
    /// Creates the provider metadata source of one name from the options registered under that name.
    /// </summary>
    /// <param name="serviceProvider">The provider that supplies the source's dependencies and options.</param>
    /// <param name="serviceKey">The name of the source, its service key.</param>
    /// <returns>The provider metadata source of that name.</returns>
    private static DefaultProviderMetadataSource CreateSource(
        IServiceProvider serviceProvider,
        object? serviceKey
    )
    {
        var monitor = serviceProvider.GetRequiredService<
            IOptionsMonitor<ProviderMetadataSourceOptions>
        >();
        var sourceOptions = monitor.Get(serviceKey as string ?? string.Empty);
        return ActivatorUtilities.CreateInstance<DefaultProviderMetadataSource>(
            serviceProvider,
            sourceOptions
        );
    }
}
