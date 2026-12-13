// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Security.Cryptography;
using NCode.Buffers;

namespace NCode.Jose.DPoP;

/// <summary>
/// Builds the key and the expiry under which a DPoP proof is recorded in the replay cache.
/// </summary>
// See ADR-1629.
internal static class DPoPReplayKey
{
    /// <summary>
    /// The purpose that starts a DPoP proof's replay key, which keeps it apart from a JWT's key in a shared cache.
    /// </summary>
    private const string KeyPrefix = "dpop:";

    /// <summary>
    /// The size, in bytes, of the big-endian unsigned length written before each part of the key.
    /// </summary>
    private const int LengthPrefixSize = 4;

    // See ADR-1629 decisions 1 and 3.
    /// <summary>
    /// Builds the replay key: <c>dpop:</c> and the base64url SHA-256 of the length-prefixed parts.
    /// </summary>
    /// <param name="jwkThumbprint">The thumbprint of the key that signed the proof.</param>
    /// <param name="jti">The proof's <c>jti</c>.</param>
    /// <returns>The replay key.</returns>
    public static string Create(string jwkThumbprint, string jti)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        AppendPart(hash, jwkThumbprint);
        AppendPart(hash, jti);

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        hash.GetHashAndReset(digest);
        var encoded = BinaryTextEncoding.EncodeToString(digest, BinaryTextFormat.Base64UrlStrict);
        return KeyPrefix + encoded;
    }

    // See ADR-1629 decision 5. The sum saturates as ADR-1587 says, with the same guard as ExpiryTime.Add in
    // NCode.Jose.Discovery and ClockSkewBounds.GetLatestEnd in NCode.Jwt: each package keeps its own copy, since
    // ADR-1557 lets no implementation package reference another.
    /// <summary>
    /// Gets the instant the proof's entry expires, saturating at <see cref="DateTimeOffset.MaxValue"/>.
    /// </summary>
    /// <param name="issuedAt">The proof's <c>iat</c>.</param>
    /// <param name="lifetime">The proof's accepted lifetime.</param>
    /// <returns>The <paramref name="issuedAt"/> plus <paramref name="lifetime"/>, or the largest instant.</returns>
    public static DateTimeOffset GetExpiresAt(DateTimeOffset issuedAt, TimeSpan lifetime) =>
        DateTimeOffset.MaxValue - issuedAt <= lifetime
            ? DateTimeOffset.MaxValue
            : issuedAt + lifetime;

    /// <summary>
    /// Appends a part's UTF-8 byte length, as a 4-byte big-endian unsigned integer, then its UTF-8 bytes.
    /// </summary>
    /// <param name="hash">The hash being computed.</param>
    /// <param name="part">The part to append.</param>
    private static void AppendPart(IncrementalHash hash, string part)
    {
        var bytes = SecureEncoding.UTF8.GetBytes(part);
        Span<byte> lengthPrefix = stackalloc byte[LengthPrefixSize];
        BinaryPrimitives.WriteUInt32BigEndian(lengthPrefix, (uint)bytes.Length);
        hash.AppendData(lengthPrefix);
        hash.AppendData(bytes);
    }
}
