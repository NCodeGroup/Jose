// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Cose;

namespace NCode.Cwt.Issuance;

/// <summary>
/// Describes how an issued CBOR Web Token (CWT) is encrypted: with credentials as a <c>COSE_Encrypt0</c> message, or
/// with recipients as a <c>COSE_Encrypt</c> message. Exactly one of them is given.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1680 decision 1.
[PublicAPI]
public sealed class CwtEncryptionParameters
{
    /// <summary>
    /// Gets the credentials that encrypt the token as a <c>COSE_Encrypt0</c> message.
    /// </summary>
    public CoseCredentials? Credentials { get; init; }

    /// <summary>
    /// Gets the recipients that encrypt the token as a <c>COSE_Encrypt</c> message.
    /// </summary>
    public CoseRecipients? Recipients { get; init; }

    /// <summary>
    /// Gets the Base IV (RFC 9052 §3.1) of the encryption layer, whose nonce <see cref="PartialIv"/> makes: exactly
    /// the nonce size of its content encryption algorithm. It is set together with <see cref="PartialIv"/>.
    /// <c>null</c>, the default, encrypts with a random <c>IV</c>.
    /// </summary>
    // See ADR-1741 decision 2.
    public ReadOnlyMemory<byte>? BaseIv { get; init; }

    /// <summary>
    /// Gets the Partial IV (RFC 9052 §3.1) that the encryption layer carries instead of a random <c>IV</c>: one byte to
    /// the nonce size, left-padded with zeros and XORed with <see cref="BaseIv"/> to make the nonce. One Partial IV is
    /// never used twice under one key and Base IV.
    /// <c>null</c>, the default, encrypts with a random <c>IV</c>.
    /// </summary>
    // See ADR-1741 decision 2.
    public ReadOnlyMemory<byte>? PartialIv { get; init; }
}
