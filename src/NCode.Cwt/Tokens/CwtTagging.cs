// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using NCode.Cose;

namespace NCode.Cwt.Tokens;

/// <summary>
/// Reads and writes the CWT tag (RFC 8392 §6) that may come before the COSE message of a token.
/// </summary>
// See ADR-1410.
internal static class CwtTagging
{
    // Major type 6 with a one-byte argument (RFC 8949 §3.1), which carries tag 61.
    private const byte CborTagWithOneByteArgument = 0xD8;

    /// <summary>
    /// Gets the COSE message of a token: the bytes after the CWT tag when the token carries it, and otherwise the
    /// token.
    /// </summary>
    /// <param name="token">The encoded token, with or without the CWT tag.</param>
    /// <returns>The COSE message.</returns>
    /// <exception cref="CoseException">The token is not a well-formed CBOR data item.</exception>
    public static ReadOnlyMemory<byte> RemoveTag(ReadOnlyMemory<byte> token)
    {
        try
        {
            var reader = new CborReader(token, CborConformanceMode.Strict);
            if (
                reader.PeekState() == CborReaderState.Tag
                && (ulong)reader.PeekTag() == CwtConstants.Tag
            )
            {
                reader.ReadTag();
                return token[^reader.BytesRemaining..];
            }

            return token;
        }
        catch (Exception exception)
            when (exception is CborContentException or InvalidOperationException)
        {
            throw new CoseException(
                CoseFailureCodes.InvalidMessage,
                "The token is not a well-formed CBOR data item.",
                exception
            );
        }
    }

    /// <summary>
    /// Writes the CWT tag before the COSE message of a token.
    /// </summary>
    /// <param name="message">The encoded COSE message.</param>
    /// <returns>The message under the CWT tag.</returns>
    public static byte[] AddTag(ReadOnlySpan<byte> message) =>
        [CborTagWithOneByteArgument, (byte)CwtConstants.Tag, .. message];
}
