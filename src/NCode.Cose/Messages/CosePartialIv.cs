// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cose.Messages;

/// <summary>
/// Makes the nonce of an encrypted layer from its Partial IV and a Base IV (RFC 9052 §3.1): the Partial IV,
/// left-padded with zeros to the nonce's size, XORed with the Base IV.
/// </summary>
// See ADR-1737.
internal static class CosePartialIv
{
    /// <summary>
    /// Makes a nonce from a Base IV and a Partial IV.
    /// </summary>
    /// <param name="baseIv">The Base IV, exactly the nonce's size.</param>
    /// <param name="partialIv">The Partial IV, one byte to the nonce's size.</param>
    /// <param name="nonceSizeBytes">The size of the nonce the content encryption algorithm needs.</param>
    /// <param name="nonce">The nonce, or an empty array when the sizes make none.</param>
    /// <returns><see langword="true"/> when the Base IV is exactly the nonce's size and the Partial IV one byte to
    /// that size; otherwise, <see langword="false"/>.</returns>
    public static bool TryCreateNonce(
        ReadOnlySpan<byte> baseIv,
        ReadOnlySpan<byte> partialIv,
        int nonceSizeBytes,
        out byte[] nonce
    )
    {
        if (
            baseIv.Length != nonceSizeBytes
            || partialIv.IsEmpty
            || partialIv.Length > nonceSizeBytes
        )
        {
            nonce = [];
            return false;
        }

        nonce = baseIv.ToArray();
        var offset = nonceSizeBytes - partialIv.Length;
        for (var i = 0; i < partialIv.Length; i++)
            nonce[offset + i] ^= partialIv[i];

        return true;
    }
}
