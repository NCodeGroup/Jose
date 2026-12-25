// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Jose;
using NCode.PropertyBag;
using NCode.Secrets.Keys;

namespace NCode.Jwt.Validation;

/// <summary>
/// Resolves the key of a JWT from its <c>x5c</c> header parameter (RFC 7515 §4.1.6): the end-entity certificate's key,
/// once its chain builds to a trust anchor the caller names, and never to the platform's trust store. It serves any
/// JWT, such as a client assertion, and is the Inline X.509 Certificates mechanism of an SD-JWT VC's issuer
/// (draft-ietf-oauth-sd-jwt-vc-28 §2.5). <c>UseX509CertificateChain</c> binds it to a validation.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1652 decisions 3 and 4 and ADR-1677.
[PublicAPI]
public interface IX509ChainKeyResolver
{
    /// <summary>
    /// Resolves the key of a token from its <c>x5c</c> header parameter, and records the certificate's subject and URI
    /// names in the property bag as an <see cref="X509ChainIssuer"/> under <see cref="X509ChainIssuer.PropertyKey"/>.
    /// The <see cref="X509ChainIssuerRequirement"/> that <c>UseX509CertificateChain</c> adds binds the token's
    /// <c>iss</c> to them, and fails a token whose resolution records none.
    /// </summary>
    /// <param name="token">The token whose header names the chain.</param>
    /// <param name="trustAnchors">The certificates the chain must build to, at least one; the caller owns and disposes
    /// them.</param>
    /// <param name="revocationMode">How the chain's revocation is checked once it has built to an anchor with no
    /// revocation check: <see cref="X509RevocationMode.NoCheck"/> reads no revocation data,
    /// <see cref="X509RevocationMode.Offline"/> only what the platform has cached, and
    /// <see cref="X509RevocationMode.Online"/> may fetch the CRLs and OCSP responses the certificates name. No build
    /// downloads a certificate.</param>
    /// <param name="propertyBag">The property bag of the validation, which receives the certificate's names.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests, observed before the header is
    /// read and before each build of the chain; a build that has started runs to its end.</param>
    /// <returns>The key of the end-entity certificate alone.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="token"/>, <paramref name="trustAnchors"/> or
    /// <paramref name="propertyBag"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="trustAnchors"/> is empty.</exception>
    /// <exception cref="JwtValidationException">The header carries no <c>x5c</c>
    /// (<see cref="JwtValidationFailureCodes.KeyNotFound"/>), or the <c>x5c</c> is malformed, a certificate or its key
    /// cannot be read, or the chain does not build to a trust anchor
    /// (<see cref="JwtValidationFailureCodes.InvalidCertificate"/>).</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is canceled before the header
    /// is read or before a build of the chain starts.</exception>
    ValueTask<IReadOnlyCollection<SecretKey>> ResolveAsync(
        JoseToken token,
        IReadOnlyList<X509Certificate2> trustAnchors,
        X509RevocationMode revocationMode,
        IPropertyBag propertyBag,
        CancellationToken cancellationToken
    );
}
