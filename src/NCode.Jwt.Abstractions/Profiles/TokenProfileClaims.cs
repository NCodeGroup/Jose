// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using NCode.Buffers;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Makes the claims that every token profile's builder writes the same way: the <c>jti</c>, and the copy of the
/// caller's extra claims, which must not hold a claim the builder writes.
/// </summary>
// See ADR-1643 decision 6.
internal static class TokenProfileClaims
{
    /// <summary>
    /// The number of random bytes of a generated <c>jti</c>.
    /// </summary>
    private const int TokenIdSizeBytes = 16;

    /// <summary>
    /// Gets the <c>jti</c> a builder writes.
    /// </summary>
    /// <param name="tokenId">The identifier the caller sets, or <see langword="null"/> to make a random one.</param>
    /// <returns>The caller's identifier, or the base64url text, without padding, of <see cref="TokenIdSizeBytes"/>
    /// random bytes, which are not sensitive because the token publishes them.</returns>
    /// <exception cref="InvalidOperationException"><paramref name="tokenId"/> is empty.</exception>
    // See ADR-1557 decision 1, which puts builders over NCode.Buffers in an abstractions package, and ADR-1567,
    // which takes random bytes from BufferFactory.RentRandom.
    public static string GetTokenId(string? tokenId)
    {
        if (tokenId is not null)
        {
            return tokenId.Length == 0
                ? throw new InvalidOperationException("The token identifier is empty.")
                : tokenId;
        }

        using var lease = BufferFactory.RentRandom(
            TokenIdSizeBytes,
            isSensitive: false,
            out Span<byte> bytes
        );
        return BinaryTextEncoding.EncodeToString(bytes, BinaryTextFormat.Base64UrlStrict);
    }

    /// <summary>
    /// Copies the caller's extra claims, and checks that the copy holds no claim the builder writes, so that no extra
    /// claim replaces one the builder sets.
    /// </summary>
    /// <param name="extraClaims">The caller's extra claims, or <see langword="null"/> for none.</param>
    /// <param name="builderClaimNames">The names of the claims the builder writes.</param>
    /// <returns>A new ordinal dictionary that holds the extra claims.</returns>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="extraClaims"/> holds a claim that the builder writes.
    /// </exception>
    public static Dictionary<string, object> CopyExtraClaims(
        IReadOnlyDictionary<string, object>? extraClaims,
        ImmutableArray<string> builderClaimNames
    )
    {
        var claims = extraClaims is null
            ? new Dictionary<string, object>(StringComparer.Ordinal)
            : new Dictionary<string, object>(extraClaims, StringComparer.Ordinal);

        foreach (var claimName in builderClaimNames)
        {
            if (claims.ContainsKey(claimName))
                throw new InvalidOperationException(
                    $"The extra payload claims hold the '{claimName}' claim, which the builder writes."
                );
        }

        return claims;
    }
}
