// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;

namespace NCode.Cose.Messages;

/// <summary>
/// An encrypted message, read and resolved for decryption.
/// </summary>
/// <param name="Parsed">The parsed message.</param>
/// <param name="Binding">The content encryption algorithm of the message.</param>
/// <param name="Algorithm">The implementation of the content encryption algorithm.</param>
/// <param name="Nonce">The initialization vector.</param>
/// <param name="Ciphertext">The ciphertext, followed by its authentication tag.</param>
/// <param name="Structure">The encoded <c>Enc_structure</c>, the additional authenticated data.</param>
// See ADR-1733.
internal sealed record EncryptedMessage(
    ParsedCoseMessage Parsed,
    CoseAlgorithmBinding Binding,
    AuthenticatedEncryptionAlgorithm Algorithm,
    ReadOnlyMemory<byte> Nonce,
    ReadOnlyMemory<byte> Ciphertext,
    byte[] Structure
);
