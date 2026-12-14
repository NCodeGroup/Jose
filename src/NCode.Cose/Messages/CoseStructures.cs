// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;

namespace NCode.Cose.Messages;

/// <summary>
/// Builds the structures that a COSE signature, authentication code or encryption covers (RFC 9052 §4.4, §5.3, §6.3).
/// Each is written in the deterministic encoding, with an empty protected bucket as a zero-length byte string.
/// </summary>
// See ADR-1409.
internal static class CoseStructures
{
    /// <summary>
    /// Builds the <c>Sig_structure</c> of a <c>COSE_Sign1</c> message.
    /// </summary>
    public static byte[] Sign1(
        ReadOnlySpan<byte> bodyProtected,
        ReadOnlySpan<byte> externalAad,
        ReadOnlySpan<byte> payload
    )
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(4);
        writer.WriteTextString("Signature1");
        writer.WriteByteString(bodyProtected);
        writer.WriteByteString(externalAad);
        writer.WriteByteString(payload);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Builds the <c>Sig_structure</c> of one signature of a <c>COSE_Sign</c> message.
    /// </summary>
    public static byte[] Signature(
        ReadOnlySpan<byte> bodyProtected,
        ReadOnlySpan<byte> signProtected,
        ReadOnlySpan<byte> externalAad,
        ReadOnlySpan<byte> payload
    )
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(5);
        writer.WriteTextString("Signature");
        writer.WriteByteString(bodyProtected);
        writer.WriteByteString(signProtected);
        writer.WriteByteString(externalAad);
        writer.WriteByteString(payload);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Builds the <c>MAC_structure</c> of a <c>COSE_Mac0</c> or <c>COSE_Mac</c> message.
    /// </summary>
    public static byte[] Mac(
        string context,
        ReadOnlySpan<byte> bodyProtected,
        ReadOnlySpan<byte> externalAad,
        ReadOnlySpan<byte> payload
    )
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(4);
        writer.WriteTextString(context);
        writer.WriteByteString(bodyProtected);
        writer.WriteByteString(externalAad);
        writer.WriteByteString(payload);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Builds the <c>Enc_structure</c> of a <c>COSE_Encrypt0</c> or <c>COSE_Encrypt</c> message, which is the
    /// additional authenticated data of its content encryption.
    /// </summary>
    public static byte[] Encrypt(
        string context,
        ReadOnlySpan<byte> bodyProtected,
        ReadOnlySpan<byte> externalAad
    )
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(3);
        writer.WriteTextString(context);
        writer.WriteByteString(bodyProtected);
        writer.WriteByteString(externalAad);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Builds the <c>Countersign_structure</c> of a full countersignature (RFC 9338 §3.3).
    /// </summary>
    /// <param name="countered">The layer the countersignature counters.</param>
    /// <param name="signProtected">The countersignature's protected bucket, as the structures carry it.</param>
    /// <param name="externalAad">The external data.</param>
    /// <returns>The encoded structure, whose context is <c>CounterSignatureV2</c> when the layer has another field and
    /// <c>CounterSignature</c> otherwise.</returns>
    // See ADR-1655 decision 2.
    public static byte[] Countersignature(
        CoseCountersignedLayer countered,
        ReadOnlySpan<byte> signProtected,
        ReadOnlySpan<byte> externalAad
    )
    {
        const string context = "CounterSignature";
        const string contextV2 = "CounterSignatureV2";

        var hasOtherField = countered.OtherField is not null;
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(hasOtherField ? 6 : 5);
        writer.WriteTextString(hasOtherField ? contextV2 : context);
        writer.WriteByteString(countered.BodyProtected.Span);
        writer.WriteByteString(signProtected);
        WriteCounteredParts(writer, countered, externalAad);
        return writer.Encode();
    }

    /// <summary>
    /// Builds the <c>Countersign_structure</c> of an abbreviated countersignature, which leaves
    /// <c>sign_protected</c> out (RFC 9338 §3.3).
    /// </summary>
    /// <param name="countered">The layer the countersignature counters.</param>
    /// <param name="externalAad">The external data.</param>
    /// <returns>The encoded structure, whose context is <c>CounterSignature0V2</c> when the layer has another field
    /// and <c>CounterSignature0</c> otherwise.</returns>
    // See ADR-1655 decision 2.
    public static byte[] AbbreviatedCountersignature(
        CoseCountersignedLayer countered,
        ReadOnlySpan<byte> externalAad
    )
    {
        const string context = "CounterSignature0";
        const string contextV2 = "CounterSignature0V2";

        var hasOtherField = countered.OtherField is not null;
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(hasOtherField ? 5 : 4);
        writer.WriteTextString(hasOtherField ? contextV2 : context);
        writer.WriteByteString(countered.BodyProtected.Span);
        WriteCounteredParts(writer, countered, externalAad);
        return writer.Encode();
    }

    /// <summary>
    /// Writes the end of a <c>Countersign_structure</c>: the external data, the payload and, when the layer has
    /// another field, <c>other_fields</c>, and closes the structure.
    /// </summary>
    /// <param name="writer">The writer of the structure.</param>
    /// <param name="countered">The layer the countersignature counters.</param>
    /// <param name="externalAad">The external data.</param>
    private static void WriteCounteredParts(
        CborWriter writer,
        CoseCountersignedLayer countered,
        ReadOnlySpan<byte> externalAad
    )
    {
        writer.WriteByteString(externalAad);
        writer.WriteByteString(countered.Payload.Span);
        if (countered.OtherField is { } other)
        {
            writer.WriteStartArray(1);
            writer.WriteByteString(other.Span);
            writer.WriteEndArray();
        }

        writer.WriteEndArray();
    }
}
