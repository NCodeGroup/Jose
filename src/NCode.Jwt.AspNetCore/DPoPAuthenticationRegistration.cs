// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using NCode.Jwt.AspNetCore.Authentication;
using NCode.Registration;

namespace NCode.Jwt.AspNetCore;

// See ADR-1626 decisions 4 to 6 and ADR-1640 decision 1.
/// <summary>
/// Provides extension methods for <see cref="AuthenticationBuilder"/> to register the DPoP authentication scheme.
/// </summary>
[PublicAPI]
public static class DPoPAuthenticationRegistration
{
    /// <param name="builder">The <see cref="AuthenticationBuilder"/> to add the scheme to.</param>
    extension(AuthenticationBuilder builder)
    {
        /// <summary>
        /// Adds the DPoP authentication scheme under its default name,
        /// <see cref="DPoPAuthenticationDefaults.AuthenticationScheme"/>. The host fails to start when the options of
        /// the scheme hold a value that <see cref="DPoPAuthenticationOptions.ValidationParameters"/>,
        /// <see cref="DPoPAuthenticationOptions.ProofAlgorithms"/> or
        /// <see cref="DPoPAuthenticationOptions.ProofLifetime"/> says it refuses.
        /// </summary>
        /// <param name="jwtLibrary">The builder that <c>AddJwtLibrary()</c> returned, which proves the JWT validator and
        /// the DPoP request validator are registered.</param>
        /// <param name="configureOptions">The action that states the <see cref="DPoPAuthenticationOptions"/> of the
        /// scheme.</param>
        /// <returns>The <see cref="AuthenticationBuilder"/> so that additional calls can be chained.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="jwtLibrary"/> or
        /// <paramref name="configureOptions"/> is <see langword="null"/>, or the
        /// <see cref="AuthenticationBuilder"/> is <see langword="null"/>.</exception>
        public AuthenticationBuilder AddDPoPAuthentication(
            IServiceBuilder<JwtLibrary> jwtLibrary,
            Action<DPoPAuthenticationOptions> configureOptions
        ) =>
            builder.AddDPoPAuthentication(
                jwtLibrary,
                DPoPAuthenticationDefaults.AuthenticationScheme,
                configureOptions
            );

        /// <summary>
        /// Adds the DPoP authentication scheme under the specified name. The host fails to start when the options of
        /// the scheme hold a value that <see cref="DPoPAuthenticationOptions.ValidationParameters"/>,
        /// <see cref="DPoPAuthenticationOptions.ProofAlgorithms"/> or
        /// <see cref="DPoPAuthenticationOptions.ProofLifetime"/> says it refuses.
        /// </summary>
        /// <param name="jwtLibrary">The builder that <c>AddJwtLibrary()</c> returned, which proves the JWT validator and
        /// the DPoP request validator are registered.</param>
        /// <param name="authenticationScheme">The name of the scheme.</param>
        /// <param name="configureOptions">The action that states the <see cref="DPoPAuthenticationOptions"/> of the
        /// scheme.</param>
        /// <returns>The <see cref="AuthenticationBuilder"/> so that additional calls can be chained.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="jwtLibrary"/> or
        /// <paramref name="configureOptions"/> is <see langword="null"/>, or the
        /// <see cref="AuthenticationBuilder"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="authenticationScheme"/> is
        /// <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="authenticationScheme"/> is empty.</exception>
        public AuthenticationBuilder AddDPoPAuthentication(
            IServiceBuilder<JwtLibrary> jwtLibrary,
            string authenticationScheme,
            Action<DPoPAuthenticationOptions> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(jwtLibrary);
            ArgumentNullException.ThrowIfNull(configureOptions);
            ArgumentException.ThrowIfNullOrEmpty(authenticationScheme);

            var services = builder.Services;

            var validator = ServiceDescriptor.Singleton<
                IValidateOptions<DPoPAuthenticationOptions>,
                DPoPAuthenticationOptionsValidator
            >();
            services.TryAddEnumerable(validator);

            services.AddOptions<DPoPAuthenticationOptions>(authenticationScheme).ValidateOnStart();

            return builder.AddScheme<DPoPAuthenticationOptions, DPoPAuthenticationHandler>(
                authenticationScheme,
                configureOptions
            );
        }

        /// <summary>
        /// Adds the DPoP authentication scheme under its default name,
        /// <see cref="DPoPAuthenticationDefaults.AuthenticationScheme"/>, with an action that also receives the
        /// application's services, such as the provider metadata source of the authority whose keys verify each token.
        /// The host fails to start when the options of the scheme hold a value that
        /// <see cref="DPoPAuthenticationOptions.ValidationParameters"/>,
        /// <see cref="DPoPAuthenticationOptions.ProofAlgorithms"/> or
        /// <see cref="DPoPAuthenticationOptions.ProofLifetime"/> says it refuses.
        /// </summary>
        /// <param name="jwtLibrary">The builder that <c>AddJwtLibrary()</c> returned, which proves the JWT validator and
        /// the DPoP request validator are registered.</param>
        /// <param name="configureOptions">The action that states the <see cref="DPoPAuthenticationOptions"/> of the
        /// scheme from the application's services.</param>
        /// <returns>The <see cref="AuthenticationBuilder"/> so that additional calls can be chained.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="jwtLibrary"/> or
        /// <paramref name="configureOptions"/> is <see langword="null"/>, or the
        /// <see cref="AuthenticationBuilder"/> is <see langword="null"/>.</exception>
        public AuthenticationBuilder AddDPoPAuthentication(
            IServiceBuilder<JwtLibrary> jwtLibrary,
            Action<DPoPAuthenticationOptions, IServiceProvider> configureOptions
        ) =>
            builder.AddDPoPAuthentication(
                jwtLibrary,
                DPoPAuthenticationDefaults.AuthenticationScheme,
                configureOptions
            );

        /// <summary>
        /// Adds the DPoP authentication scheme under the specified name, with an action that also receives the
        /// application's services, such as the provider metadata source of the authority whose keys verify each token.
        /// The host fails to start when the options of the scheme hold a value that
        /// <see cref="DPoPAuthenticationOptions.ValidationParameters"/>,
        /// <see cref="DPoPAuthenticationOptions.ProofAlgorithms"/> or
        /// <see cref="DPoPAuthenticationOptions.ProofLifetime"/> says it refuses.
        /// </summary>
        /// <param name="jwtLibrary">The builder that <c>AddJwtLibrary()</c> returned, which proves the JWT validator and
        /// the DPoP request validator are registered.</param>
        /// <param name="authenticationScheme">The name of the scheme.</param>
        /// <param name="configureOptions">The action that states the <see cref="DPoPAuthenticationOptions"/> of the
        /// scheme from the application's services.</param>
        /// <returns>The <see cref="AuthenticationBuilder"/> so that additional calls can be chained.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="jwtLibrary"/> or
        /// <paramref name="configureOptions"/> is <see langword="null"/>, or the
        /// <see cref="AuthenticationBuilder"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="authenticationScheme"/> is
        /// <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="authenticationScheme"/> is empty.</exception>
        public AuthenticationBuilder AddDPoPAuthentication(
            IServiceBuilder<JwtLibrary> jwtLibrary,
            string authenticationScheme,
            Action<DPoPAuthenticationOptions, IServiceProvider> configureOptions
        )
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(jwtLibrary);
            ArgumentNullException.ThrowIfNull(configureOptions);
            ArgumentException.ThrowIfNullOrEmpty(authenticationScheme);

            builder
                .Services.AddOptions<DPoPAuthenticationOptions>(authenticationScheme)
                .Configure(configureOptions);

            return builder.AddDPoPAuthentication(jwtLibrary, authenticationScheme, static _ => { });
        }
    }
}
