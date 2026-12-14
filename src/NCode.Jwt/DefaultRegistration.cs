// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Diagnostics.Metrics;
using JetBrains.Annotations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Jose;
using NCode.Jwt.Claims;
using NCode.Jwt.Encoding;
using NCode.Jwt.Profiles;
using NCode.Jwt.Telemetry;
using NCode.Jwt.Validation;
using NCode.Registration;

namespace NCode.Jwt;

/// <summary>
/// Provides extension methods for <see cref="IServiceBuilder{T}"/> to register the services needed for encoding and
/// validating JSON Web Tokens (JWT).
/// </summary>
[PublicAPI]
public static class DefaultRegistration
{
    /// <param name="builder">The <see cref="IServiceBuilder{T}"/> to configure services for
    /// <see cref="JoseLibrary"/>.</param>
    extension(IServiceBuilder<JoseLibrary> builder)
    {
        /// <summary>
        /// Registers the JSON Web Token (JWT) encoder, validator, built-in validation handlers and
        /// <see cref="IX509ChainKeyResolver"/>, which takes a token's key from its <c>x5c</c> certificate chain, layered
        /// on the <see cref="JoseLibrary"/>.
        /// </summary>
        /// <returns>The <see cref="IServiceBuilder{T}"/> so that additional calls can be chained.</returns>
        public IServiceBuilder<JwtLibrary> AddJwtLibrary()
        {
            var serviceCollection = builder.ServiceCollection;

            var newBuilder = builder.NewBuilder<JwtLibrary>();

            // Each operation's duration and span, through the host's meter factory when it registers one (ADR-1635).
            serviceCollection.TryAddSingleton(static serviceProvider =>
            {
                var meterFactory = serviceProvider.GetService<IMeterFactory>();
                return new JwtMetrics(meterFactory);
            });

            serviceCollection.TryAddSingleton<IJwtEncoder, DefaultJwtEncoder>();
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

            var claimValueHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                ClaimValueRequirementHandler
            >();
            var tokenTypeHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                TokenTypeRequirementHandler
            >();
            var tokenLifetimeHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                TokenLifetimeRequirementHandler
            >();
            var certificateLifetimeHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                CertificateLifetimeRequirementHandler
            >();
            var assertionHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                AssertionRequirementHandler
            >();
            var tokenReplayHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                TokenReplayRequirementHandler
            >();
            var requiredClaimHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                RequiredClaimRequirementHandler
            >();
            var trustedAudienceHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                TrustedAudienceRequirementHandler
            >();
            var authorizedPartyHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                AuthorizedPartyRequirementHandler
            >();
            var authenticationTimeHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                AuthenticationTimeRequirementHandler
            >();
            var tokenHashHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                TokenHashRequirementHandler
            >();
            var statusListTokenHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                StatusListTokenRequirementHandler
            >();
            var tokenStatusHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                TokenStatusRequirementHandler
            >();
            var prohibitedClaimHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                ProhibitedClaimRequirementHandler
            >();
            var anyRequiredClaimHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                AnyRequiredClaimRequirementHandler
            >();
            var securityEventsHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                SecurityEventsRequirementHandler
            >();
            var x509ChainIssuerHandler = ServiceDescriptor.Singleton<
                IJwtValidationHandler,
                X509ChainIssuerRequirementHandler
            >();
            serviceCollection.TryAddEnumerable([
                claimValueHandler,
                tokenTypeHandler,
                tokenLifetimeHandler,
                certificateLifetimeHandler,
                assertionHandler,
                tokenReplayHandler,
                requiredClaimHandler,
                trustedAudienceHandler,
                authorizedPartyHandler,
                authenticationTimeHandler,
                tokenHashHandler,
                statusListTokenHandler,
                tokenStatusHandler,
                prohibitedClaimHandler,
                anyRequiredClaimHandler,
                securityEventsHandler,
                x509ChainIssuerHandler,
            ]);

            return newBuilder;
        }
    }
}

/// <summary>
/// Provides extension methods for <see cref="IServiceBuilder{T}"/> to register custom JSON Web Token (JWT) validation
/// handlers.
/// </summary>
[PublicAPI]
public static class JwtValidationHandlerRegistration
{
    /// <param name="builder">The <see cref="IServiceBuilder{T}"/> to configure services for
    /// <see cref="JwtLibrary"/>.</param>
    extension(IServiceBuilder<JwtLibrary> builder)
    {
        /// <summary>
        /// Registers a custom <see cref="IJwtValidationHandler"/> so external code can contribute its own JSON Web
        /// Token (JWT) validation requirements.
        /// </summary>
        /// <typeparam name="THandler">The <see cref="IJwtValidationHandler"/> implementation to register.</typeparam>
        /// <returns>The <see cref="IServiceBuilder{T}"/> so that additional calls can be chained.</returns>
        public IServiceBuilder<JwtLibrary> AddJwtValidationHandler<
            [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] THandler
        >()
            where THandler : class, IJwtValidationHandler
        {
            var handler = ServiceDescriptor.Singleton<IJwtValidationHandler, THandler>();
            builder.ServiceCollection.TryAddEnumerable(handler);
            return builder;
        }
    }
}
