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
}
