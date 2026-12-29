// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;

namespace NCode.Cose.Messages;

/// <summary>
/// Encodes the <c>COSE_KDF_Context</c> of a recipient (RFC 9053 §5.2), the info of its key derivation: the content
/// algorithm, the PartyU and PartyV values the recipient carries, the size of the derived key and the recipient's
/// protected bucket.
/// </summary>
// See ADR-1735.
internal static class CoseKdfContext
{
    /// <summary>
    /// Encodes the context.
    /// </summary>
    /// <param name="algorithm">The identifier of the algorithm the derived key is for.</param>
    /// <param name="keyDataLengthBits">The size, in bits, of the derived key.</param>
    /// <param name="protectedBytes">The recipient's encoded protected bucket.</param>
    /// <param name="protectedHeaders">The recipient's protected header parameters.</param>
    /// <param name="unprotectedHeaders">The recipient's unprotected header parameters.</param>
    /// <returns>The encoded context.</returns>
    /// <exception cref="CoseException">A PartyU or PartyV value has a type it may not have.</exception>
    public static byte[] Encode(
        int algorithm,
        int keyDataLengthBits,
        ReadOnlySpan<byte> protectedBytes,
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders
    )
    {
        var writer = new CborWriter(CborConformanceMode.Strict);
        writer.WriteStartArray(4);
        writer.WriteInt32(algorithm);
        foreach (
            var (identity, nonce, other) in new[]
            {
                (
                    CoseHeaderLabels.PartyUIdentity,
                    CoseHeaderLabels.PartyUNonce,
                    CoseHeaderLabels.PartyUOther
                ),
                (
                    CoseHeaderLabels.PartyVIdentity,
                    CoseHeaderLabels.PartyVNonce,
                    CoseHeaderLabels.PartyVOther
                ),
            }
        )
        {
            var identityValue = Find(identity);
            var nonceValue = Find(nonce);
            var otherValue = Find(other);
            writer.WriteStartArray(3);
            WriteParty(writer, identityValue, allowInteger: false);
            WriteParty(writer, nonceValue, allowInteger: true);
            WriteParty(writer, otherValue, allowInteger: false);
            writer.WriteEndArray();
        }

        writer.WriteStartArray(2);
        writer.WriteInt32(keyDataLengthBits);
        writer.WriteByteString(protectedBytes);
        writer.WriteEndArray();
        writer.WriteEndArray();
        return writer.Encode();

        CoseValue? Find(long label) =>
            protectedHeaders.TryGetValue(label, out var value)
            || unprotectedHeaders.TryGetValue(label, out value)
                ? value
                : null;
    }

    /// <summary>
    /// Reads the salt of a recipient (RFC 9053 §5.1), which is a byte string.
    /// </summary>
    /// <param name="protectedHeaders">The recipient's protected header parameters.</param>
    /// <param name="unprotectedHeaders">The recipient's unprotected header parameters.</param>
    /// <returns>The salt, or no bytes when the recipient carries none.</returns>
    /// <exception cref="CoseException">The salt is not a byte string.</exception>
    public static ReadOnlyMemory<byte> ReadSalt(
        IReadOnlyDictionary<CoseLabel, CoseValue> protectedHeaders,
        IReadOnlyDictionary<CoseLabel, CoseValue> unprotectedHeaders
    )
    {
        if (
            !protectedHeaders.TryGetValue(CoseHeaderLabels.Salt, out var value)
            && !unprotectedHeaders.TryGetValue(CoseHeaderLabels.Salt, out value)
        )
            return ReadOnlyMemory<byte>.Empty;

        if (!value.TryGetByteString(out var salt))
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "The salt of a recipient is not a byte string."
            );

        return salt;
    }

    /// <summary>
    /// Writes a PartyU or PartyV value as it is encoded, or as null when the recipient carries none.
    /// </summary>
    /// <param name="writer">The writer of the context.</param>
    /// <param name="value">The value, or <c>null</c>.</param>
    /// <param name="allowInteger">Whether the value may be an integer, as a nonce may.</param>
    /// <exception cref="CoseException">The value has a type it may not have.</exception>
    private static void WriteParty(CborWriter writer, CoseValue? value, bool allowInteger)
    {
        if (value is null)
        {
            writer.WriteNull();
            return;
        }

        if (!value.TryGetByteString(out _) && !(allowInteger && value.TryGetInt64(out _)))
            throw new CoseException(
                CoseFailureCodes.InvalidHeader,
                "A PartyU or PartyV value of a recipient has a type it may not have."
            );

        writer.WriteEncodedValue(value.EncodedValue.Span);
    }
}
