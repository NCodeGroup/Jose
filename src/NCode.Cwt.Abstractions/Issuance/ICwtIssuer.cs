// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Cose;

namespace NCode.Cwt.Issuance;

/// <summary>
/// Issues CBOR Web Tokens (CWT, RFC 8392): a claims set protected by a <c>COSE_Sign1</c> or <c>COSE_Mac0</c> message,
/// optionally inside a <c>COSE_Encrypt0</c> or <c>COSE_Encrypt</c> message.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
// See ADR-1410.
[PublicAPI]
public interface ICwtIssuer
{
    /// <summary>
    /// Issues a CWT.
    /// </summary>
    /// <param name="parameters">The claims and the protection of the token.</param>
    /// <param name="cancellationToken">A token to cancel the signing.</param>
    /// <returns>The encoded token.</returns>
    /// <exception cref="ArgumentException">A parameter is invalid, such as an additional claim that the typed members
    /// own, an expiration time that is not after the start of the token, or a Base IV or Partial IV for a token that
    /// is not encrypted.</exception>
    ValueTask<byte[]> IssueAsync(
        CwtIssuanceParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Adds a full version 2 countersignature (RFC 9338) to the body of a token's <c>COSE_Sign1</c> or <c>COSE_Mac0</c>
    /// message, and returns the token with only that body's unprotected header bucket changed, under the CWT tag when
    /// the token carries it. It verifies nothing of the token.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded token with the countersignature added.</returns>
    /// <exception cref="ArgumentException">The token is encrypted, or <see cref="ICoseSerializer.CountersignAsync"/>
    /// refuses the countersigner or the token.</exception>
    /// <exception cref="CoseException">The token is malformed.</exception>
    // See ADR-1670.
    ValueTask<byte[]> CountersignAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Creates a full version 2 countersignature (RFC 9338) of the body of a token's <c>COSE_Sign1</c> or
    /// <c>COSE_Mac0</c> message and returns it alone, as a standalone <c>COSE_Countersignature</c> under CBOR tag 19,
    /// leaving the token as it is. It verifies nothing of the token.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The countersigner, and what the countersignature covers besides the token.</param>
    /// <param name="cancellationToken">A token to cancel the countersigning.</param>
    /// <returns>The encoded standalone countersignature.</returns>
    /// <exception cref="ArgumentException">The token is encrypted, or
    /// <see cref="ICoseSerializer.CountersignStandaloneAsync"/> refuses the countersigner or the token.</exception>
    /// <exception cref="CoseException">The token is malformed.</exception>
    // See ADR-1670.
    ValueTask<byte[]> CountersignStandaloneAsync(
        ReadOnlyMemory<byte> token,
        CwtCountersigningParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Encrypts a token's tagged <c>COSE_Sign1</c>, <c>COSE_Sign</c>, <c>COSE_Mac0</c> or <c>COSE_Mac</c> message as a
    /// <c>COSE_Encrypt0</c> or <c>COSE_Encrypt</c> message, and returns it under the CWT tag when the token carries it,
    /// so a token countersigned after issuance is encrypted after its signatures. It verifies nothing of the token.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <param name="parameters">The credentials or the recipients that encrypt the token.</param>
    /// <returns>The encoded encrypted token.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The token is encrypted, the parameters give neither or both of credentials
    /// and recipients, or <see cref="ICoseSerializer.EncodeEncrypt0"/> or <see cref="ICoseSerializer.EncodeEncrypt"/>
    /// refuses them.</exception>
    /// <exception cref="CoseException">The token is malformed, or its message carries no COSE tag.</exception>
    // See ADR-1680.
    byte[] Encrypt(ReadOnlyMemory<byte> token, CwtEncryptionParameters parameters);
}
