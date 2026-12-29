// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Describes how a COSE message is encoded: the header parameters of its body, the external data it is bound to, and
/// whether its content is detached or its tag omitted. Each header bucket is copied when it is set and refuses
/// <see langword="null"/>, so a change the caller makes to its own dictionary afterwards changes nothing the serializer
/// checks or writes.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1680 decision 6 and ADR-1683.
[PublicAPI]
public sealed class CoseEncodingParameters
{
    /// <summary>
    /// Gets the extra parameters of the protected header bucket of the message body. The library owns <c>alg</c>,
    /// <c>IV</c> and <c>Partial IV</c>.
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
    /// Gets the parameters of the unprotected header bucket of the message body. The library owns the countersignature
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
    /// Gets the external additional authenticated data that the signature, authentication code or encryption is bound
    /// to without carrying it in the message.
    /// </summary>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <summary>
    /// Gets a value indicating whether the content, or the ciphertext, is left out of the message. The verifier then
    /// supplies it.
    /// </summary>
    public bool DetachContent { get; init; }

    /// <summary>
    /// Gets a value indicating whether the COSE tag is left out of the message. The verifier then names the message
    /// type.
    /// </summary>
    public bool OmitTag { get; init; }

    /// <summary>
    /// Gets the X.509 certificate header parameters that a <c>COSE_Sign1</c> message carries from its signing key's
    /// certificate and issuers. Every other message refuses a value other than
    /// <see cref="CoseCertificateHeaders.None"/>; a <c>COSE_Sign</c> signer sets
    /// <see cref="CoseSigner.CertificateHeaders"/> instead.
    /// </summary>
    public CoseCertificateHeaders CertificateHeaders { get; init; }

    /// <summary>
    /// Gets the Base IV (RFC 9052 §3.1) of a <c>COSE_Encrypt0</c> or <c>COSE_Encrypt</c> message whose nonce
    /// <see cref="PartialIv"/> makes: exactly the nonce size of its content encryption algorithm. It is set together
    /// with <see cref="PartialIv"/>, and every other message refuses it.
    /// </summary>
    // See ADR-1737 decision 3.
    public ReadOnlyMemory<byte>? BaseIv { get; init; }

    /// <summary>
    /// Gets the Partial IV (RFC 9052 §3.1) that a <c>COSE_Encrypt0</c> or <c>COSE_Encrypt</c> message carries instead of
    /// a random <c>IV</c>: one byte to the nonce size, left-padded with zeros and XORed with <see cref="BaseIv"/> to
    /// make the nonce. One Partial IV is never used twice under one key and Base IV. Every other message refuses it.
    /// </summary>
    // See ADR-1737 decision 3.
    public ReadOnlyMemory<byte>? PartialIv { get; init; }
}
