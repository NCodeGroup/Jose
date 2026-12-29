// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Cose;
using NCode.Jose.StatusLists;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Issuance;

/// <summary>
/// Describes a CBOR Web Token (CWT) to issue: its claims and how it is protected. Each collection is copied when it is
/// set and refuses <see langword="null"/>, so a change the caller makes to its own collection afterwards changes
/// nothing the issuer checks or writes.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1410, ADR-1680 decision 6 and ADR-1683.
[PublicAPI]
public sealed class CwtIssuanceParameters
{
    /// <summary>
    /// Gets the credentials that protect the claims set: a signature algorithm yields a <c>COSE_Sign1</c> message and a
    /// message authentication code algorithm a <c>COSE_Mac0</c> message.
    /// </summary>
    public required CoseCredentials Credentials { get; init; }

    /// <summary>
    /// Gets the <c>iss</c> claim.
    /// </summary>
    public string? Issuer { get; init; }

    /// <summary>
    /// Gets the <c>sub</c> claim.
    /// </summary>
    public string? Subject { get; init; }

    /// <summary>
    /// Gets the audiences of the token: one is written as a text string, several as an array, and none as no claim.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyList<string> Audiences
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the <c>exp</c> claim.
    /// </summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>
    /// Gets the <c>nbf</c> claim.
    /// </summary>
    public DateTimeOffset? NotBefore { get; init; }

    /// <summary>
    /// Gets the <c>iat</c> claim; the current time when <c>null</c>.
    /// </summary>
    public DateTimeOffset? IssuedAt { get; init; }

    /// <summary>
    /// Gets the <c>cti</c> claim.
    /// </summary>
    public ReadOnlyMemory<byte>? CwtId { get; init; }

    /// <summary>
    /// Gets the key the token is bound to, written as the public <c>COSE_Key</c> member of the <c>cnf</c> claim.
    /// </summary>
    public SecretKey? ConfirmationKey { get; init; }

    /// <summary>
    /// Gets the type of the token, written as the protected <c>typ</c> header parameter (RFC 9596).
    /// </summary>
    public string? TokenType { get; init; }

    /// <summary>
    /// Gets the token's reference to its status in a Token Status List, written as the <c>status_list</c> member of the
    /// <c>status</c> claim, key 65535 (draft-ietf-oauth-status-list-21 §6.3). With it set,
    /// <see cref="AdditionalClaims"/> must not hold the <c>status</c> claim.
    /// </summary>
    [Experimental("NCJEXP0002")]
    public StatusListReference? StatusListReference { get; init; }

    /// <summary>
    /// Gets further claims. The claims the typed members own, keys one through eight, are refused.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyDictionary<CoseLabel, CoseValue> AdditionalClaims
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableDictionary();
        }
    } = FrozenDictionary<CoseLabel, CoseValue>.Empty;

    /// <summary>
    /// Gets the credentials that encrypt the token as a <c>COSE_Encrypt0</c> message.
    /// </summary>
    public CoseCredentials? EncryptionCredentials { get; init; }

    /// <summary>
    /// Gets the recipients that encrypt the token as a <c>COSE_Encrypt</c> message.
    /// </summary>
    public CoseRecipients? EncryptionRecipients { get; init; }

    /// <summary>
    /// Gets the Base IV (RFC 9052 §3.1) of the token's encryption layer, whose nonce <see cref="EncryptionPartialIv"/>
    /// makes: exactly the nonce size of its content encryption algorithm. It is set together with
    /// <see cref="EncryptionPartialIv"/>, and only for a token that <see cref="EncryptionCredentials"/> or
    /// <see cref="EncryptionRecipients"/> encrypts.
    /// <c>null</c>, the default, encrypts with a random <c>IV</c>.
    /// </summary>
    // See ADR-1741 decisions 2 and 3.
    public ReadOnlyMemory<byte>? EncryptionBaseIv { get; init; }

    /// <summary>
    /// Gets the Partial IV (RFC 9052 §3.1) that the token's encryption layer carries instead of a random <c>IV</c>: one
    /// byte to the nonce size, left-padded with zeros and XORed with <see cref="EncryptionBaseIv"/> to make the nonce.
    /// One Partial IV is never used twice under one key and Base IV.
    /// <c>null</c>, the default, encrypts with a random <c>IV</c>.
    /// </summary>
    // See ADR-1741 decisions 2 and 3.
    public ReadOnlyMemory<byte>? EncryptionPartialIv { get; init; }

    /// <summary>
    /// Gets a value indicating whether the CWT tag is written before the token.
    /// </summary>
    public bool WriteCwtTag { get; init; }

    /// <summary>
    /// Gets the X.509 certificate header parameters (RFC 9360) that a signed token carries from its signing key's
    /// certificate and issuers. A token authenticated with a message authentication code refuses a value other than
    /// <see cref="CoseCertificateHeaders.None"/>.
    /// </summary>
    public CoseCertificateHeaders CertificateHeaders { get; init; }

    /// <summary>
    /// Gets the keys of the claims that the token also carries in the protected <c>CWT Claims</c> header parameter
    /// (RFC 9597) of its signed or authenticated layer, each with the same value as in its claims set. Each key must name
    /// a claim the token carries; none, the default, writes no such parameter.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    // See ADR-1731 decision 2.
    public IReadOnlyCollection<CoseLabel> HeaderClaims
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];
}
