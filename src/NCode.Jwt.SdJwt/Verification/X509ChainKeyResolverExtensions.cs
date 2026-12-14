// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Jwt.Validation;

namespace NCode.Jwt.SdJwt.Verification;

/// <summary>
/// Provides extension methods for <see cref="JwtValidationParameters"/> that resolve the issuer's key from the
/// <c>x5c</c> header parameter of an SD-JWT VC's issuer-signed JWT.
/// </summary>
// See ADR-1652 decisions 3 and 5.
[PublicAPI]
public static class X509ChainKeyResolverExtensions
{
    /// <param name="parameters">The <see cref="JwtValidationParameters"/> instance.</param>
    extension(JwtValidationParameters parameters)
    {
        /// <summary>
        /// Sets <see cref="JwtValidationParameters.ResolveValidationKeysAsync"/> to resolve the key that verifies a
        /// token from its <c>x5c</c> header parameter, once the chain builds to one of the
        /// <paramref name="trustAnchors"/> and no revocation is checked. The parameters then use no other key: a token
        /// without <c>x5c</c> fails with <c>key_not_found</c>. The anchors stay the caller's to dispose.
        /// </summary>
        /// <param name="resolver">The <see cref="IX509ChainKeyResolver"/> that builds the chain.</param>
        /// <param name="trustAnchors">The certificates the chain must build to.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The parameters, the resolver or the anchors are
        /// <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">No anchor is given, or an anchor is <see langword="null"/>.</exception>
        public JwtValidationParameters UseX509CertificateChain(
            IX509ChainKeyResolver resolver,
            IEnumerable<X509Certificate2> trustAnchors
        ) => parameters.UseX509CertificateChain(resolver, trustAnchors, X509RevocationMode.NoCheck);

        /// <summary>
        /// Sets <see cref="JwtValidationParameters.ResolveValidationKeysAsync"/> to resolve the key that verifies a
        /// token from its <c>x5c</c> header parameter, once the chain builds to one of the
        /// <paramref name="trustAnchors"/> and its revocation is checked as <paramref name="revocationMode"/> says. The
        /// parameters then use no other key: a token without <c>x5c</c> fails with <c>key_not_found</c>. The anchors
        /// stay the caller's to dispose.
        /// </summary>
        /// <param name="resolver">The <see cref="IX509ChainKeyResolver"/> that builds the chain.</param>
        /// <param name="trustAnchors">The certificates the chain must build to.</param>
        /// <param name="revocationMode">How the chain's revocation is checked once it has built.</param>
        /// <returns>The <see cref="JwtValidationParameters"/> instance for method chaining.</returns>
        /// <exception cref="ArgumentNullException">The parameters, the resolver or the anchors are
        /// <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">No anchor is given, an anchor is <see langword="null"/>, or the
        /// revocation mode is not defined.</exception>
        public JwtValidationParameters UseX509CertificateChain(
            IX509ChainKeyResolver resolver,
            IEnumerable<X509Certificate2> trustAnchors,
            X509RevocationMode revocationMode
        )
        {
            ArgumentNullException.ThrowIfNull(parameters);
            ArgumentNullException.ThrowIfNull(resolver);
            ArgumentNullException.ThrowIfNull(trustAnchors);

            ImmutableArray<X509Certificate2> anchors = [.. trustAnchors];
            if (anchors.IsEmpty)
                throw new ArgumentException("No trust anchor is given.", nameof(trustAnchors));

            foreach (var anchor in anchors)
            {
                if (anchor is null)
                    throw new ArgumentException("A trust anchor is null.", nameof(trustAnchors));
            }

            if (!Enum.IsDefined(revocationMode))
                throw new ArgumentException(
                    "The revocation mode is not defined.",
                    nameof(revocationMode)
                );

            parameters.ResolveValidationKeysAsync = (token, propertyBag, _, cancellationToken) =>
                resolver.ResolveAsync(
                    token,
                    anchors,
                    revocationMode,
                    propertyBag,
                    cancellationToken
                );
            return parameters;
        }
    }
}
