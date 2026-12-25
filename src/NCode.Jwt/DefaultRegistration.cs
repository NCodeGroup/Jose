// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Jose;
using NCode.Jwt.Claims;
using NCode.Jwt.Issuance;
using NCode.Jwt.Profiles;
using NCode.Jwt.Telemetry;
using NCode.Jwt.Validation;
using NCode.Registration;

namespace NCode.Jwt;

/// <summary>
/// Provides extension methods for <c>IServiceBuilder&lt;T&gt;</c> to register the services needed for issuing and
/// validating JSON Web Tokens (JWT).
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The <c>IServiceBuilder&lt;T&gt;</c> to configure services for
    /// <see cref="JoseLibrary"/>.</param>
    extension(IServiceBuilder<JoseLibrary> builder)
    {
        /// <summary>
        /// Registers the JSON Web Token (JWT) services with the default <see cref="JwtIssuerOptions"/>.
        /// </summary>
        /// <returns>The <c>IServiceBuilder&lt;T&gt;</c> so that additional calls can be chained.</returns>
        public IServiceBuilder<JwtLibrary> AddJwtLibrary() =>
            builder.AddJwtLibrary(static _ => { });

        /// <summary>
        /// Registers the JSON Web Token (JWT) issuer, validator, built-in validation handlers and
        /// <see cref="IX509ChainKeyResolver"/>, which takes a token's key from its <c>x5c</c> certificate chain, layered
        /// on the <see cref="JoseLibrary"/>, with the <see cref="JwtIssuerOptions"/> the callback configures, validated
        /// when the host starts.
        /// </summary>
        /// <param name="configureOptions">The callback that configures the <see cref="JwtIssuerOptions"/>.</param>
        /// <returns>The <c>IServiceBuilder&lt;T&gt;</c> so that additional calls can be chained.</returns>
        public IServiceBuilder<JwtLibrary> AddJwtLibrary(Action<JwtIssuerOptions> configureOptions)
        {
            ArgumentNullException.ThrowIfNull(configureOptions);

            var serviceCollection = builder.ServiceCollection;

            var newBuilder = builder.NewBuilder<JwtLibrary>();

            // The default token lifetime is checked when the host starts (ADR-1690 decision 6).
            serviceCollection
                .AddOptions<JwtIssuerOptions>()
                .Configure(configureOptions)
                .ValidateOnStart();
            serviceCollection.AddOptionsValidator<JwtIssuerOptions, JwtIssuerOptionsValidator>();

            // Each operation's duration and span, through the host's meter factory when it registers one (ADR-1635).
            serviceCollection.TryAddSingleton(static serviceProvider =>
            {
                var meterFactory = serviceProvider.GetService<IMeterFactory>();
                return new JwtMetrics(meterFactory);
            });

            serviceCollection.TryAddSingleton<IJwtIssuer, DefaultJwtIssuer>();
            serviceCollection.TryAddSingleton<
                IClaimsIdentityFactory,
                DefaultClaimsIdentityFactory
            >();
            serviceCollection.TryAddSingleton<IJwtValidator, DefaultJwtValidator>();
            // The x5c key resolver serves any JWT, an SD-JWT's issuer-signed JWT included. See ADR-1677.
            serviceCollection.TryAddSingleton<IX509ChainKeyResolver, DefaultX509ChainKeyResolver>();
            serviceCollection.TryAddSingleton<
                IJwtStatusListTokenReader,
                DefaultJwtStatusListTokenReader
            >();

            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                ClaimValueRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                TokenTypeRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                TokenLifetimeRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                CertificateLifetimeRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                AssertionRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                TokenReplayRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                RequiredClaimRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                TrustedAudienceRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                AuthorizedPartyRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                AuthenticationTimeRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                TokenHashRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                StatusListTokenRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                TokenStatusRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                ProhibitedClaimRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                AnyRequiredClaimRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                SecurityEventsRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                X509ChainIssuerRequirementHandler
            >();
            serviceCollection.TryAddEnumerableSingleton<
                IJwtValidationHandler,
                ReplicatedClaimRequirementHandler
            >();

            return newBuilder;
        }
    }
}
