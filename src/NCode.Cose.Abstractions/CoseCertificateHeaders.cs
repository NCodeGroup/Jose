// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Names the X.509 certificate header parameters (RFC 9360) that a signer writes from its key's certificate and the
/// certificates of its issuers.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1654.
[PublicAPI]
public enum CoseCertificateHeaders
{
    /// <summary>
    /// No certificate header parameter.
    /// </summary>
    None = 0,

    /// <summary>
    /// The key's certificate and its issuers' certificates as <c>x5chain</c> in the protected header bucket.
    /// </summary>
    ProtectedChain = 1,

    /// <summary>
    /// The key's certificate and its issuers' certificates as <c>x5chain</c> in the unprotected header bucket, and the
    /// SHA-256 <c>x5t</c> of the key's certificate in the protected header bucket, which protects it.
    /// </summary>
    UnprotectedChain = 2,

    /// <summary>
    /// The SHA-256 <c>x5t</c> of the key's certificate alone, in the protected header bucket, for a verifier that holds
    /// the certificate.
    /// </summary>
    Thumbprint = 3,
}
