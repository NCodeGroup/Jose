// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Cose;
using NCode.Secrets.Keys;

namespace NCode.Cwt.Validation;

/// <summary>
/// States the whole policy a CBOR Web Token (CWT) is validated under. Nothing is unrestricted by default: the algorithm
/// and issuer lists must name what is accepted, the keys are given explicitly, and a token that carries an audience is
/// refused unless the caller names its audiences. Each collection is copied when it is set, and one that isn't nullable
/// refuses <see langword="null"/>, so a change the caller makes to its own collection afterwards changes nothing the
/// validator checks or applies.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1410 and ADR-1680 decision 6.
[PublicAPI]
public sealed class CwtValidationParameters
{
    /// <summary>
    /// Gets the identifiers of the signature or message authentication code algorithms the validator permits. The list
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
    /// Gets the issuers the validator accepts, compared ordinally. The list must not be empty.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public required IReadOnlyCollection<string> ValidIssuers
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    }

    /// <summary>
    /// Gets the keys that verify the token. Either the keys, <see cref="ResolveValidationKeysAsync"/> or
    /// <see cref="CertificateChainPolicy"/> is required; the validator never falls back to the keys of the server
    /// itself.
    /// </summary>
    public IReadOnlyCollection<SecretKey>? ValidationKeys
    {
        get;
        init => field = value?.ToImmutableArray();
    }

    /// <summary>
    /// Gets the callback that resolves the verification keys from the headers of the token, used when
    /// <see cref="ValidationKeys"/> is <c>null</c>.
    /// </summary>
    public ResolveCwtValidationKeysAsync? ResolveValidationKeysAsync { get; init; }

    /// <summary>
    /// Gets the audiences the validator identifies as, compared ordinally, or <c>null</c> when it identifies with none,
    /// in which case a token that carries an audience is refused. When set, the token must carry one of them.
    /// </summary>
    public IReadOnlyCollection<string>? ValidAudiences
    {
        get;
        init => field = value?.ToImmutableArray();
    }

    /// <summary>
    /// Gets the keys that decrypt an encrypted token, or <c>null</c> to refuse an encrypted token.
    /// </summary>
    public IReadOnlyCollection<SecretKey>? DecryptionKeys
    {
        get;
        init => field = value?.ToImmutableArray();
    }

    /// <summary>
    /// Gets the identifiers of the content encryption algorithms the validator permits. The list must not be empty when
    /// <see cref="DecryptionKeys"/> is set.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<int> ValidContentEncryptionAlgorithms
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the identifiers of the key distribution algorithms the validator permits for the recipients of a token.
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
    /// Gets the sender keys the validator accepts for an ECDH-SS recipient that names its sender's static key by its key
    /// identifier, in the encryption layer or in the MACed message: each one's public key agrees the shared secret with
    /// a decryption or validation key. The default is empty, which leaves such a recipient without a sender key.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    // See ADR-1742 decision 3.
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
    /// Gets the Base IV (RFC 9052 §3.1) that the <c>Partial IV</c> of an encrypted token's encryption layer, left-padded
    /// with zeros, is XORed with to make its nonce: exactly the nonce size of the layer's content encryption algorithm.
    /// <c>null</c>, the default, refuses a token whose encryption layer carries a <c>Partial IV</c> with
    /// <c>invalid_header</c>. A layer with an <c>IV</c> ignores it.
    /// </summary>
    // See ADR-1741 decision 1.
    public ReadOnlyMemory<byte>? DecryptionBaseIv { get; init; }

    /// <summary>
    /// Gets the type the token must declare in its protected <c>typ</c> header parameter, compared ordinally, or
    /// <c>null</c> to accept any.
    /// </summary>
    public string? TokenType { get; init; }

    /// <summary>
    /// Gets the tolerance for the lifetime of the token and the expiry of keys. The default value is five minutes.
    /// </summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets a value indicating whether the token must carry an expiration time. The default value is <c>true</c>.
    /// </summary>
    public bool RequireExpirationTime { get; init; } = true;

    /// <summary>
    /// Gets the longest lifetime the validator accepts, measured from the earlier of the issued-at and not-before
    /// times; it implies that the token carries an expiration time.
    /// </summary>
    public TimeSpan? MaxLifetime { get; init; }

    /// <summary>
    /// Gets a value indicating whether the token must carry a not-before time.
    /// </summary>
    public bool RequireNotBefore { get; init; }

    /// <summary>
    /// Gets a value indicating whether the token must carry an issued-at time.
    /// </summary>
    public bool RequireIssuedAt { get; init; }

    /// <summary>
    /// Gets the keys of the claims the token must carry.
    /// </summary>
    /// <exception cref="ArgumentNullException">The value is <see langword="null"/>.</exception>
    public IReadOnlyCollection<CoseLabel> RequiredClaims
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value.ToImmutableArray();
        }
    } = [];

    /// <summary>
    /// Gets the labels of critical header parameters the validator understands beyond the ones the library does.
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
    /// Gets the external additional authenticated data the authenticated message is bound to.
    /// </summary>
    public ReadOnlyMemory<byte> ExternalAad { get; init; }

    /// <summary>
    /// Gets the countersignatures the token must carry, or <c>null</c> to check none. With a policy, a token is refused
    /// with <c>invalid_countersignature</c> unless a countersignature of the body of its authenticated message verifies
    /// with one of the policy's keys.
    /// </summary>
    // See ADR-1670 decision 5.
    public CwtCountersignaturePolicy? Countersignatures { get; init; }

    /// <summary>
    /// Gets the type of the message when it carries no tag, or <c>null</c> to refuse an untagged message.
    /// </summary>
    public CoseMessageType? UntaggedMessageType { get; init; }

    /// <summary>
    /// Gets the policy that builds the chain of the token's <c>x5chain</c> header parameter, whose end-entity
    /// certificate's key then verifies the token, or <c>null</c> when a certificate in the token supplies no key. With
    /// a policy, <see cref="ValidationKeys"/> and <see cref="ResolveValidationKeysAsync"/> may both be <c>null</c>; the
    /// policy obeys the rules of <see cref="CoseVerificationParameters.CertificateChainPolicy"/>.
    /// </summary>
    public X509ChainPolicy? CertificateChainPolicy { get; init; }

    /// <summary>
    /// Gets the check of the token's status in a Token Status List, which runs after every other rule, or <c>null</c>
    /// to check no status. With a check, a token without a <c>status</c> claim that names its status list is refused.
    /// </summary>
    // See ADR-1666.
    [Experimental("NCJEXP0002")]
    public CwtTokenStatusCheck? TokenStatusCheck { get; init; }
}
