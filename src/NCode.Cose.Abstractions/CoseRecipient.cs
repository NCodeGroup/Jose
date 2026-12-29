// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Cose;

/// <summary>
/// Describes one recipient of a <c>COSE_Mac</c> or <c>COSE_Encrypt</c> message: the key and the key distribution
/// algorithm that yield the content key, and the recipient's header parameters. Its header bucket is copied when it is
/// set and refuses <see langword="null"/>, so a change the caller makes to its own dictionary afterwards changes
/// nothing the serializer checks or writes.
/// </summary>
/// <param name="credentials">The recipient key and its key distribution algorithm.</param>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1680 decision 6 and ADR-1683.
[PublicAPI]
public sealed class CoseRecipient(CoseCredentials credentials)
{
    /// <summary>
    /// Gets the recipient key and its key distribution algorithm.
    /// </summary>
    public CoseCredentials Credentials { get; } =
        credentials ?? throw new ArgumentNullException(nameof(credentials));

    /// <summary>
    /// Gets the sender's static private key of an ECDH-SS recipient, which agrees the shared secret with the recipient
    /// key, or <see langword="null"/> for every other recipient. The recipient names it by its key identifier when it
    /// has one, and carries its public key otherwise.
    /// </summary>
    public SecretKey? SenderKey { get; init; }

    /// <summary>
    /// Gets the extra parameters of the unprotected header bucket of the recipient. The library owns <c>alg</c>, the
    /// countersignature parameters (RFC 9338), an ECDH-ES recipient's ephemeral key and an ECDH-SS recipient's static
    /// key or static key id. The protected bucket of a recipient holds only the <c>alg</c> of an ECDH-ES or ECDH-SS
    /// recipient, and is empty otherwise.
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
}
