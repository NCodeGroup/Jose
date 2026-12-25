// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Cose.Algorithms;
using NCode.Secrets.Keys;

namespace NCode.Cose;

/// <summary>
/// The result of decrypting a COSE message into a buffer the caller owns: what decrypted the message. The plaintext is
/// in the caller's buffer, not in this result.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1693.
[PublicAPI]
public sealed class CoseDecryptedMessage
{
    /// <summary>
    /// Gets the type of the message.
    /// </summary>
    public required CoseMessageType MessageType { get; init; }

    /// <summary>
    /// Gets the protected header bucket of the message body.
    /// </summary>
    public required IReadOnlyDictionary<CoseLabel, CoseValue> ProtectedHeaders { get; init; }

    /// <summary>
    /// Gets the unprotected header bucket of the message body.
    /// </summary>
    public required IReadOnlyDictionary<CoseLabel, CoseValue> UnprotectedHeaders { get; init; }

    /// <summary>
    /// Gets the content encryption algorithm that decrypted the message.
    /// </summary>
    public required CoseAlgorithm Algorithm { get; init; }

    /// <summary>
    /// Gets the key that decrypted the message: the direct key or the recipient key.
    /// </summary>
    public required SecretKey Key { get; init; }

    /// <summary>
    /// Gets the headers of the recipient that yielded the key, or <c>null</c> when the message has no recipient.
    /// </summary>
    public CoseLayerHeaders? Recipient { get; init; }
}
