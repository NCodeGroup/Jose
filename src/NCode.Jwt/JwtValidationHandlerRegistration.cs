// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Jwt.Validation;
using NCode.Registration;

namespace NCode.Jwt;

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
            builder.ServiceCollection.TryAddEnumerableSingleton<IJwtValidationHandler, THandler>();
            return builder;
        }
    }
}
