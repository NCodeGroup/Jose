// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using NCode.Buffers;

namespace NCode.Jwt.SdJwt.Profiles;

/// <summary>
/// Reads the <c>vct#integrity</c> claim of an SD-JWT VC and checks a Type Metadata document against it: a string of
/// one or more space-separated hash expressions, each an algorithm name, a dash and a standard base64 digest with
/// optional <c>?</c> options, as the W3C Subresource Integrity format writes them.
/// </summary>
// See ADR-1653 decisions 3 and 4, and draft-ietf-oauth-sd-jwt-vc-28 §6.
internal static class VctIntegrity
{
    /// <summary>
    /// The size, in bytes, of the largest digest this class computes, that of <c>sha512</c>.
    /// </summary>
    private const int MaxDigestSize = 64;

    /// <summary>
    /// The rank of an algorithm this class doesn't compute.
    /// </summary>
    private const int UnknownRank = 0;

    /// <summary>
    /// The rank of <c>sha256</c>, the weakest algorithm this class computes.
    /// </summary>
    private const int Sha256Rank = 1;

    /// <summary>
    /// The rank of <c>sha384</c>.
    /// </summary>
    private const int Sha384Rank = 2;

    /// <summary>
    /// The rank of <c>sha512</c>, the strongest algorithm this class computes.
    /// </summary>
    private const int Sha512Rank = 3;

    /// <summary>
    /// Gets the characters an algorithm name may hold: ASCII letters and digits.
    /// </summary>
    private static SearchValues<char> AlgorithmCharacters { get; } =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");

    /// <summary>
    /// Gets the characters a standard base64 digest may hold: ASCII letters and digits, <c>+</c>, <c>/</c> and
    /// <c>=</c>.
    /// </summary>
    private static SearchValues<char> Base64Characters { get; } =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=");

    /// <summary>
    /// Determines whether a <c>vct#integrity</c> value is one or more well-formed hash expressions separated by
    /// spaces.
    /// </summary>
    /// <param name="value">The value of the claim.</param>
    /// <returns><c>true</c> when every non-empty piece is a hash expression and there is at least one; otherwise,
    /// <c>false</c>.</returns>
    public static bool IsWellFormed(string value)
    {
        var count = 0;
        foreach (var range in value.AsSpan().Split(' '))
        {
            var expression = value.AsSpan(range);
            if (expression.IsEmpty)
                continue;

            if (!TryParse(expression, out _, out _))
                return false;

            count++;
        }

        return count > 0;
    }

    /// <summary>
    /// Determines whether a document is the one a <c>vct#integrity</c> value names: a digest of the strongest of
    /// <c>sha512</c>, <c>sha384</c> and <c>sha256</c> that the value names is the document's. An algorithm of another
    /// name is ignored.
    /// </summary>
    /// <param name="value">The value of the claim.</param>
    /// <param name="document">The octets of the document.</param>
    /// <returns><c>true</c> when a digest of the strongest known algorithm is the document's; otherwise,
    /// <c>false</c>, including when the value names no known algorithm.</returns>
    public static bool Matches(string value, ReadOnlySpan<byte> document)
    {
        var strongest = UnknownRank;
        foreach (var range in value.AsSpan().Split(' '))
        {
            var expression = value.AsSpan(range);
            if (!TryParse(expression, out var algorithm, out _))
                continue;

            var rank = GetRank(algorithm);
            strongest = Math.Max(strongest, rank);
        }

        if (strongest == UnknownRank)
            return false;

        Span<byte> computed = stackalloc byte[MaxDigestSize];
        var size = ComputeDigest(strongest, document, computed);
        var digest = computed[..size];
        Span<byte> expected = stackalloc byte[MaxDigestSize];
        var matched = false;
        foreach (var range in value.AsSpan().Split(' '))
        {
            var expression = value.AsSpan(range);
            if (
                !TryParse(expression, out var algorithm, out var encoded)
                || GetRank(algorithm) != strongest
                || !BinaryTextEncoding.TryDecode(
                    encoded,
                    BinaryTextFormat.Base64,
                    expected,
                    out var written
                )
            )
                continue;

            var candidate = expected[..written];
            matched |= CryptographicOperations.FixedTimeEquals(candidate, digest);
        }

        return matched;
    }

    /// <summary>
    /// Reads one hash expression.
    /// </summary>
    /// <param name="expression">The expression, such as <c>sha256-AAAA?ct=json</c>.</param>
    /// <param name="algorithm">The algorithm name before the first dash.</param>
    /// <param name="digest">The base64 digest after the dash, without options.</param>
    /// <returns><c>true</c> when the algorithm is non-empty and of letters and digits, and the digest is non-empty
    /// standard base64; otherwise, <c>false</c>.</returns>
    private static bool TryParse(
        ReadOnlySpan<char> expression,
        out ReadOnlySpan<char> algorithm,
        out ReadOnlySpan<char> digest
    )
    {
        algorithm = default;
        digest = default;

        var dash = expression.IndexOf('-');
        if (dash <= 0)
            return false;

        var name = expression[..dash];
        if (name.ContainsAnyExcept(AlgorithmCharacters))
            return false;

        var rest = expression[(dash + 1)..];
        var options = rest.IndexOf('?');
        var encoded = options < 0 ? rest : rest[..options];
        if (
            encoded.IsEmpty
            || encoded.ContainsAnyExcept(Base64Characters)
            || !BinaryTextEncoding.IsValid(encoded, BinaryTextFormat.Base64)
        )
            return false;

        algorithm = name;
        digest = encoded;
        return true;
    }

    /// <summary>
    /// Ranks a hash algorithm by strength.
    /// </summary>
    /// <param name="algorithm">The algorithm name, compared ordinally.</param>
    /// <returns><c>Sha256Rank</c>, <c>Sha384Rank</c> or <c>Sha512Rank</c> for <c>sha256</c>, <c>sha384</c> or
    /// <c>sha512</c>; otherwise, <c>UnknownRank</c>.</returns>
    private static int GetRank(ReadOnlySpan<char> algorithm)
    {
        if (algorithm.SequenceEqual("sha256"))
            return Sha256Rank;

        if (algorithm.SequenceEqual("sha384"))
            return Sha384Rank;

        return algorithm.SequenceEqual("sha512") ? Sha512Rank : UnknownRank;
    }

    /// <summary>
    /// Computes the digest of a document with the algorithm of a rank.
    /// </summary>
    /// <param name="rank">The rank <see cref="GetRank"/> gave: <c>Sha256Rank</c>, <c>Sha384Rank</c> or
    /// <c>Sha512Rank</c>.</param>
    /// <param name="document">The octets of the document.</param>
    /// <param name="destination">The buffer for the digest, of at least <c>MaxDigestSize</c> bytes.</param>
    /// <returns>The size of the digest, in bytes.</returns>
    private static int ComputeDigest(
        int rank,
        ReadOnlySpan<byte> document,
        Span<byte> destination
    ) =>
        rank switch
        {
            Sha256Rank => SHA256.HashData(document, destination),
            Sha384Rank => SHA384.HashData(document, destination),
            _ => SHA512.HashData(document, destination),
        };
}
