// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Cose;
using NCode.Cwt.Issuance;
using NCode.Cwt.StatusLists;
using NCode.Cwt.Telemetry;
using NCode.Cwt.Validation;
using NCode.Registration;

namespace NCode.Cwt;

/// <summary>
/// Provides extension methods for <c>IServiceBuilder&lt;TMarker&gt;</c> to register CBOR Web Tokens (CWT, RFC 8392):
/// the issuer and the validator.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1410.
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="CoseLibrary"/>, whose messages
    /// carry the tokens.</param>
    extension(IServiceBuilder<CoseLibrary> builder)
    {
        /// <summary>
        /// Registers the CWT services: <see cref="ICwtIssuer"/> and <see cref="ICwtValidator"/>.
        /// </summary>
        /// <returns>The <c>IServiceBuilder&lt;T&gt;</c> of the <see cref="CwtLibrary"/>.</returns>
        public IServiceBuilder<CwtLibrary> AddCwtLibrary()
        {
            var serviceCollection = builder.ServiceCollection;
            var newBuilder = builder.NewBuilder<CwtLibrary>();

            // Each operation's duration and span, through the host's meter factory when it registers one (ADR-1635).
            serviceCollection.TryAddSingleton(static serviceProvider =>
            {
                var meterFactory = serviceProvider.GetService<IMeterFactory>();
                return new CwtMetrics(meterFactory);
            });

            serviceCollection.TryAddSingleton<ICwtIssuer, DefaultCwtIssuer>();
            serviceCollection.TryAddSingleton<ICwtValidator, DefaultCwtValidator>();
            serviceCollection.TryAddSingleton<
                ICwtStatusListTokenService,
                DefaultCwtStatusListTokenService
            >();
            serviceCollection.TryAddSingleton(TimeProvider.System);

            return newBuilder;
        }
    }
}
