// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;
using NCode.Jose.Algorithms;

namespace NCode.Cose.Messages;

/// <summary>
/// A <c>COSE_Mac</c> message, resolved for verification.
/// </summary>
/// <param name="Parsed">The parsed message.</param>
/// <param name="Binding">The message authentication code algorithm of the message.</param>
/// <param name="Algorithm">The implementation of the message authentication code algorithm.</param>
/// <param name="Content">The content.</param>
/// <param name="Structure">The encoded <c>MAC_structure</c>, the input of the message authentication code.</param>
// See ADR-1739.
internal sealed record MacMessage(
    ParsedCoseMessage Parsed,
    CoseAlgorithmBinding Binding,
    SignatureAlgorithm Algorithm,
    ReadOnlyMemory<byte> Content,
    byte[] Structure
);
