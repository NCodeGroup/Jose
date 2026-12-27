// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Jose.Discovery.Options;
using NCode.Jose.Discovery.Providers;
using NCode.Registration;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides extension methods for <c>IServiceBuilder&lt;TMarker&gt;</c> to register the resolver of the provider
/// metadata sources of issuers named at run time.
/// </summary>
/// <seealso href="/guides/discover-a-provider/"/>
// See ADR-1727 decision 1.
[PublicAPI]
public static class ProviderMetadataSourceResolverRegistration
{
    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="DiscoveryLibrary"/>.</param>
    extension(IServiceBuilder<DiscoveryLibrary> builder)
    {
        /// <summary>
        /// Registers the <see cref="IProviderMetadataSourceResolver"/> with the default
        /// <see cref="ProviderMetadataSourceResolverOptions"/>.
        /// </summary>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c>.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddProviderMetadataSourceResolver() =>
            builder.AddProviderMetadataSourceResolver(static _ => { });

        /// <summary>
        /// Registers the <see cref="IProviderMetadataSourceResolver"/> as a singleton, unless one is registered,
        /// which gives the metadata source of an issuer the host's code names at run time. The options are
        /// validated when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the
        /// <see cref="ProviderMetadataSourceResolverOptions"/>.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c>.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddProviderMetadataSourceResolver(
            Action<ProviderMetadataSourceResolverOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;

            serviceCollection
                .AddOptions<ProviderMetadataSourceResolverOptions>()
                .Configure(configureOptions)
                .ValidateOnStart();
            serviceCollection.AddOptionsValidator<
                ProviderMetadataSourceResolverOptions,
                ProviderMetadataSourceResolverOptionsValidator
            >();
            serviceCollection.TryAddSingleton<
                IProviderMetadataSourceResolver,
                DefaultProviderMetadataSourceResolver
            >();

            return builder;
        }
    }
}
