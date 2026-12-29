// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Cose;

/// <summary>
/// Describes what a verifier accepts of a signed or authenticated COSE message: the algorithms it permits, the keys it
/// trusts and the external data the message is bound to. Nothing is inferred from the message. Each collection is
/// copied when it is set and refuses <see langword="null"/>, so a change the caller makes to its own collection
/// afterwards changes nothing the serializer checks or applies.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1409, ADR-1680 decision 6 and ADR-1683.
[PublicAPI]
public sealed class CoseVerificationParameters
{
    /// <summary>
    /// Gets the identifiers of the signature or message authentication code algorithms the verifier permits. The list
    /// must not be empty.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<int> ValidAlgorithms
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets the keys the verifier trusts for the message.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<SecretKey> Keys
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets the identifiers of the key distribution algorithms the verifier permits for the recipients of a
    /// <c>COSE_Mac</c> message.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<int> ValidKeyDistributionAlgorithms
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the sender keys the party accepts for an ECDH-SS recipient that names its sender's static key by its key
    /// identifier: each one's public key agrees the shared secret with a recipient key.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<SecretKey> SenderKeys
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the external additional authenticated data the message is bound to.
    /// </summary>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <summary>
    /// Gets the detached content, or <c>null</c> when the message carries its content.
    /// </summary>
    public ReadOnlyMemory<byte>? DetachedContent { get; init; }

    /// <summary>
    /// Gets the labels of critical header parameters the verifier understands beyond the ones the library does.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<CoseLabel> UnderstoodCriticalHeaders
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the type of the message when it carries no tag, or <c>null</c> to refuse an untagged message.
    /// </summary>
    public CoseMessageType? UntaggedMessageType { get; init; }

    /// <summary>
    /// Gets the tolerance for the expiry of a key. The default value is five minutes.
    /// </summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets the policy that builds the chain of an <c>x5chain</c> header parameter, whose end-entity certificate's key
    /// then verifies its layer, or <c>null</c> when a certificate in the message supplies no key. The policy trusts
    /// only its own anchors: its <see cref="X509ChainPolicy.TrustMode"/> must be
    /// <see cref="X509ChainTrustMode.CustomRootTrust"/>, its <see cref="X509ChainPolicy.CustomTrustStore"/> must not be
    /// empty, and its <see cref="X509ChainPolicy.VerificationFlags"/> must not contain
    /// <see cref="X509VerificationFlags.AllowUnknownCertificateAuthority"/>,
    /// <see cref="X509VerificationFlags.IgnoreInvalidBasicConstraints"/>,
    /// <see cref="X509VerificationFlags.IgnoreNotTimeValid"/> or
    /// <see cref="X509VerificationFlags.IgnoreInvalidPolicy"/>, or else verifying throws an
    /// <see cref="ArgumentException"/> before the message is read, as
    /// <see cref="NCode.Jose.Certificates.X509AnchoredChain.ThrowIfUnsafe"/> states. The library builds with copies and
    /// leaves the policy unchanged: the chain builds without downloading a certificate, and its revocation is checked,
    /// as the policy's <see cref="X509ChainPolicy.RevocationMode"/> says, only once it has built to an anchor.
    /// </summary>
    public X509ChainPolicy? CertificateChainPolicy { get; init; }
}
