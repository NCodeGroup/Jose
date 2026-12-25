// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Security.Cryptography;
using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Jose.Replay;

/// <summary>
/// Builds the keys under which a validator records a token or a proof in an <see cref="IReplayCache"/>: a purpose,
/// such as <c>jwt</c> or <c>dpop</c>, then a colon and the base64url SHA-256 of two length-prefixed parts. The purpose
/// keeps the keys of each kind apart in a shared cache, and the length prefixes keep a character that moves from one
/// part to the other from giving the same key.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
// See ADR-1629 decisions 1 and 3.
[PublicAPI]
public static class ReplayKey
{
    /// <summary>
    /// The size, in bytes, of the big-endian unsigned length written before each part of the key.
    /// </summary>
    private const int LengthPrefixSize = 4;

    /// <summary>
    /// Builds a replay key: <paramref name="purpose"/>, a colon and the base64url SHA-256 of each part's UTF-8 byte
    /// length, as a 4-byte big-endian unsigned integer, followed by its UTF-8 bytes.
    /// </summary>
    /// <param name="purpose">The purpose that starts the key, such as <c>jwt</c> or <c>dpop</c>.</param>
    /// <param name="firstPart">The first part, such as a token's <c>iss</c> or a proof key's thumbprint.</param>
    /// <param name="secondPart">The second part, such as a token's or a proof's <c>jti</c>.</param>
    /// <returns>The replay key.</returns>
    public static string Create(string purpose, string firstPart, string secondPart)
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose);
        ArgumentNullException.ThrowIfNull(firstPart);
        ArgumentNullException.ThrowIfNull(secondPart);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        AppendPart(hash, firstPart);
        AppendPart(hash, secondPart);

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        hash.GetHashAndReset(digest);
        var encoded = BinaryTextEncoding.EncodeToString(digest, BinaryTextFormat.Base64UrlStrict);
        return purpose + ":" + encoded;
    }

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
