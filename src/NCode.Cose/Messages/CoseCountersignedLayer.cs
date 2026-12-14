// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Messages;

/// <summary>
/// Holds a layer that countersignatures counter, and what each of them covers of it besides its own protected bucket
/// and the external data (RFC 9338 §3.3).
/// </summary>
/// <param name="Target">The name of the layer.</param>
/// <param name="BodyProtected">The layer's protected bucket, as the structures carry it.</param>
/// <param name="Payload">The content or ciphertext of a message body, or the signature of a <c>COSE_Signature</c> or of
/// a full countersignature.</param>
/// <param name="OtherField">The signature or tag of a <c>COSE_Sign1</c>, <c>COSE_Mac0</c> or <c>COSE_Mac</c> body, or
/// <c>null</c> for any other layer.</param>
// See ADR-1655 decision 2.
internal readonly record struct CoseCountersignedLayer(
    CoseCountersignatureTarget Target,
    ReadOnlyMemory<byte> BodyProtected,
    ReadOnlyMemory<byte> Payload,
    ReadOnlyMemory<byte>? OtherField
);
