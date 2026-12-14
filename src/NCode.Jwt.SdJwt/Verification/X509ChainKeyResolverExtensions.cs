// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.Jwt.Validation;
using NCode.PropertyBag;
using NCode.Secrets.Keys;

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
        /// <paramref name="trustAnchors"/>, without downloading a certificate and with no revocation check, so the
        /// build reaches no network. The parameters then use no other key: a token without <c>x5c</c> fails with
        /// <c>key_not_found</c>. A key whose resolution records no end-entity certificate fails with
        /// <c>invalid_certificate</c>. The anchors stay the caller's to dispose.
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
        /// <paramref name="trustAnchors"/> without downloading a certificate, and then its revocation is checked as
        /// <paramref name="revocationMode"/> says, which with <see cref="X509RevocationMode.Online"/> may fetch the CRLs
        /// and OCSP responses the certificates name. The parameters then use no other key: a token without <c>x5c</c>
        /// fails with <c>key_not_found</c>. A key whose resolution records no end-entity certificate fails with
        /// <c>invalid_certificate</c>. The anchors stay the caller's to dispose.
        /// </summary>
        /// <param name="resolver">The <see cref="IX509ChainKeyResolver"/> that builds the chain.</param>
        /// <param name="trustAnchors">The certificates the chain must build to.</param>
        /// <param name="revocationMode">How the chain's revocation is checked once it has built to an anchor with no
        /// revocation check: <see cref="X509RevocationMode.NoCheck"/> reads no revocation data,
        /// <see cref="X509RevocationMode.Offline"/> only what the platform has cached, and
        /// <see cref="X509RevocationMode.Online"/> may fetch the CRLs and OCSP responses the certificates name. No build
        /// downloads a certificate.</param>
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
                ResolveAsync(
                    resolver,
                    token,
                    anchors,
                    revocationMode,
                    propertyBag,
                    cancellationToken
                );
            return parameters;
        }
    }

    /// <summary>
    /// Resolves the key of a token with the resolver, and refuses it when the resolution recorded no end-entity
    /// certificate to bind the credential's <c>iss</c> claim to.
    /// </summary>
    /// <param name="resolver">The <see cref="IX509ChainKeyResolver"/> that builds the chain.</param>
    /// <param name="token">The token whose header names the chain.</param>
    /// <param name="anchors">The certificates the chain must build to.</param>
    /// <param name="revocationMode">How the chain's revocation is checked once it has built.</param>
    /// <param name="propertyBag">The property bag of the validation, which receives the certificate's names.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The keys the resolver gave.</returns>
    /// <exception cref="JwtValidationException">The resolver refused the token, or it recorded no end-entity
    /// certificate (<see cref="JwtValidationFailureCodes.InvalidCertificate"/>).</exception>
    private static async ValueTask<IEnumerable<SecretKey>> ResolveAsync(
        IX509ChainKeyResolver resolver,
        JoseToken token,
        ImmutableArray<X509Certificate2> anchors,
        X509RevocationMode revocationMode,
        IPropertyBag propertyBag,
        CancellationToken cancellationToken
    )
    {
        var keys = await resolver
            .ResolveAsync(token, anchors, revocationMode, propertyBag, cancellationToken)
            .ConfigureAwait(false);

        // The verifier binds the 'iss' claim to the record, so a resolution that records none fails closed rather
        // than skip the binding. See ADR-1652 decision 4.
        if (!propertyBag.TryGetValue(X509ChainIssuer.PropertyKey, out var issuer) || issuer is null)
            throw new JwtValidationException(
                "The x5c key resolver recorded no end-entity certificate to bind the 'iss' claim to."
            )
            {
                FailureCode = JwtValidationFailureCodes.InvalidCertificate,
            };

        return keys;
    }
}
