// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Jose.Discovery.Options;
using NCode.Jose.Discovery.StatusLists;
using NCode.Jose.StatusLists;
using NCode.Registration;

namespace NCode.Jose.Discovery;

/// <summary>
/// Provides extension methods for <see cref="IServiceBuilder{TMarker}"/> to register the HTTP resolver of status list
/// tokens.
/// </summary>
// See ADR-1676 decision 1.
[PublicAPI]
public static class StatusListTokenResolverRegistration
{
    /// <param name="builder">The <see cref="IServiceBuilder{T}"/> of the <see cref="DiscoveryLibrary"/>.</param>
    extension(IServiceBuilder<DiscoveryLibrary> builder)
    {
        /// <summary>
        /// Registers the HTTP <see cref="IStatusListTokenResolver"/> with the default
        /// <see cref="StatusListTokenResolverOptions"/>.
        /// </summary>
        /// <returns>The same <see cref="IServiceBuilder{T}"/>.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddStatusListTokenResolver() =>
            builder.AddStatusListTokenResolver(static _ => { });

        /// <summary>
        /// Registers the HTTP <see cref="IStatusListTokenResolver"/> as a singleton, unless one is registered, to pass
        /// to <c>ValidateTokenStatus</c> or <c>CwtTokenStatusCheck</c>. It keeps each token for its <c>ttl</c>, never
        /// past its <c>exp</c>. The options are validated when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the
        /// <see cref="StatusListTokenResolverOptions"/>.</param>
        /// <returns>The same <see cref="IServiceBuilder{T}"/>.</returns>
        public IServiceBuilder<DiscoveryLibrary> AddStatusListTokenResolver(
            Action<StatusListTokenResolverOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;

            serviceCollection
                .AddOptions<StatusListTokenResolverOptions>()
                .Configure(configureOptions)
                .ValidateOnStart();
            var validator = ServiceDescriptor.Singleton<
                IValidateOptions<StatusListTokenResolverOptions>,
                StatusListTokenResolverOptionsValidator
            >();
            serviceCollection.TryAddEnumerable(validator);
            serviceCollection.TryAddSingleton<StatusListTokenSourceFactory>();
            serviceCollection.TryAddSingleton<
                IStatusListTokenResolver,
                DefaultStatusListTokenResolver
            >();

            return builder;
        }
    }
}
