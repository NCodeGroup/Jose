// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Describes one signer of a <c>COSE_Sign</c> message, or a full countersigner (RFC 9338 §3.1): its credentials and the
/// header parameters of its signature. Each header bucket is copied when it is set and refuses <see langword="null"/>,
/// so a change the caller makes to its own dictionary afterwards changes nothing the serializer checks or writes.
/// </summary>
/// <param name="credentials">The credentials of the signer.</param>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1680 decision 6 and ADR-1683.
[PublicAPI]
public sealed class CoseSigner(CoseCredentials credentials)
{
    /// <summary>
    /// Gets the credentials of the signer.
    /// </summary>
    public CoseCredentials Credentials { get; } =
        credentials ?? throw new ArgumentNullException(nameof(credentials));

    /// <summary>
    /// Gets the extra parameters of the protected header bucket of the signature. The library owns <c>alg</c>.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyDictionary<CoseLabel, CoseValue> ProtectedHeaders
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableDictionary();
        }
    } = FrozenDictionary<CoseLabel, CoseValue>.Empty;

    /// <summary>
    /// Gets the parameters of the unprotected header bucket of the signature. The library owns the countersignature
    /// parameters (RFC 9338).
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyDictionary<CoseLabel, CoseValue> UnprotectedHeaders
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableDictionary();
        }
    } = FrozenDictionary<CoseLabel, CoseValue>.Empty;

    /// <summary>
    /// Gets the X.509 certificate header parameters that the signature carries from the signer's key's certificate and
    /// issuers.
    /// </summary>
    public CoseCertificateHeaders CertificateHeaders { get; init; }
}
