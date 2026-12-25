// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using NCode.Jose.DPoP;
using NCode.Jose.Replay;
using NCode.Registration;

namespace NCode.Jose;

/// <summary>
/// Provides extension methods for <c>IServiceBuilder&lt;T&gt;</c> to configure the options of the services that
/// <c>AddJoseLibrary</c> registers, in the same chain as the registration.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public static class JoseLibraryConfigurationRegistration
{
    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="JoseLibrary"/>.</param>
    extension(IServiceBuilder<JoseLibrary> builder)
    {
        /// <summary>
        /// Configures the <see cref="MemoryReplayCacheOptions"/> of the in-memory <see cref="IReplayCache"/> that
        /// <c>AddJoseLibrary</c> registers, which are validated when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the options.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that additional calls can be chained.</returns>
        public IServiceBuilder<JoseLibrary> ConfigureReplayCache(
            Action<MemoryReplayCacheOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configureOptions);

            builder.ServiceCollection.Configure(configureOptions);
            return builder;
        }

        /// <summary>
        /// Configures the <see cref="DPoPNonceOptions"/> of the in-memory <see cref="IDPoPNonceService"/> that
        /// <c>AddJoseLibrary</c> registers, which are validated when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the options.</param>
        /// <returns>The same <c>IServiceBuilder&lt;T&gt;</c> so that additional calls can be chained.</returns>
        public IServiceBuilder<JoseLibrary> ConfigureDPoPNonces(
            Action<DPoPNonceOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configureOptions);

            builder.ServiceCollection.Configure(configureOptions);
            return builder;
        }
    }
}
