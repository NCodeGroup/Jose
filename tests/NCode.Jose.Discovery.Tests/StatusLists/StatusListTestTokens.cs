// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Cbor;
using NCode.Buffers;

namespace NCode.Jose.Discovery.Tests.StatusLists;

/// <summary>
/// Builds the status list tokens the status list tests read, without a signature that verifies: the cache reads only
/// their <c>exp</c> and <c>ttl</c> claims.
/// </summary>
public static class StatusListTestTokens
{
    /// <summary>
    /// Builds a compact JWT, in UTF-8, of the given payload.
    /// </summary>
    /// <param name="payloadJson">The JSON of the payload.</param>
    /// <returns>The token, whose signature is not a real one.</returns>
    public static byte[] Jwt(string payloadJson)
    {
        const string headerJson = """{"alg":"ES256","typ":"statuslist+jwt"}""";
        var header = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(headerJson),
            BinaryTextFormat.Base64UrlStrict
        );
        var payload = BinaryTextEncoding.EncodeToString(
            SecureEncoding.UTF8.GetBytes(payloadJson),
            BinaryTextFormat.Base64UrlStrict
        );
        return SecureEncoding.UTF8.GetBytes($"{header}.{payload}.c2ln");
    }

    /// <summary>
    /// Builds a CWT: the tags, then <c>[h'A10126', {}, claims, 64 zero bytes]</c>.
    /// </summary>
    /// <param name="writeClaims">Writes the claims set.</param>
    /// <param name="tags">The tags to write before the array.</param>
    /// <returns>The token, whose signature is not a real one.</returns>
    public static byte[] Cwt(Action<CborWriter> writeClaims, params ulong[] tags)
    {
        var claimsWriter = new CborWriter(CborConformanceMode.Lax);
        writeClaims(claimsWriter);
        var claims = claimsWriter.Encode();

        var writer = new CborWriter(CborConformanceMode.Lax);
        foreach (var tag in tags)
        {
            writer.WriteTag((CborTag)tag);
        }

        writer.WriteStartArray(4);
        writer.WriteByteString([0xA1, 0x01, 0x26]);
        writer.WriteStartMap(0);
        writer.WriteEndMap();
        writer.WriteByteString(claims);
        writer.WriteByteString(new byte[64]);
        writer.WriteEndArray();
        return writer.Encode();
    }
}
