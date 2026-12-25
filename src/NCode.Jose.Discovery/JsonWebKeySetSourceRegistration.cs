// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.KeySets;
using NCode.Registration;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides extension methods for <c>IServiceBuilder&lt;TMarker&gt;</c> to register named remote key set sources.
/// </summary>
/// <seealso href="/guides/fetch-a-remote-key-set/"/>
// See ADR-1614.
[PublicAPI]
public static class JsonWebKeySetSourceRegistration
{
    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="DiscoveryLibrary"/>.</param>
    extension(IServiceBuilder<DiscoveryLibrary> builder)
    {
        /// <summary>
        /// Registers a named <see cref="IJsonWebKeySetSource"/> for the key set at an address. Resolve it with
        /// <c>GetRequiredKeyedService&lt;IJsonWebKeySetSource&gt;(name)</c>. The options are validated when the host
        /// starts.
        /// </summary>
        /// <param name="name">The name of the source, which is also its service key.</param>
        /// <param name="configureOptions">The callback that configures the <see cref="JsonWebKeySetSourceOptions"/>
        /// of the source.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c>, so more sources can be registered.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddJsonWebKeySetSource(
            string name,
            Action<JsonWebKeySetSourceOptions> configureOptions
        )
        {
            ArgumentException.ThrowIfNullOrEmpty(name);
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;

            serviceCollection
                .AddOptions<JsonWebKeySetSourceOptions>(name)
                .Configure(configureOptions)
                .ValidateOnStart();
            serviceCollection.TryAddKeyedSingleton<IJsonWebKeySetSource>(name, CreateSource);

            return builder;
        }
    }

    /// <summary>
    /// Creates the source of one name from the options registered under that name.
    /// </summary>
    /// <param name="serviceProvider">The provider that supplies the source's dependencies and options.</param>
    /// <param name="serviceKey">The name of the source, its service key.</param>
    /// <returns>The source of that name.</returns>
    private static DefaultJsonWebKeySetSource CreateSource(
        IServiceProvider serviceProvider,
        object? serviceKey
    )
    {
        var monitor = serviceProvider.GetRequiredService<
            IOptionsMonitor<JsonWebKeySetSourceOptions>
        >();
        var sourceOptions = monitor.Get(serviceKey as string ?? string.Empty);
        return ActivatorUtilities.CreateInstance<DefaultJsonWebKeySetSource>(
            serviceProvider,
            sourceOptions
        );
    }
}
