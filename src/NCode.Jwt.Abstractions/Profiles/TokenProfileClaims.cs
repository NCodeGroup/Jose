// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Security.Claims;
using NCode.Buffers;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Makes the claims that every token profile's builder writes the same way: the <c>exp</c>, the <c>jti</c>, and the
/// copies of the caller's extra claims and authorization parameters, which must not hold a claim the builder writes or
/// one the token must not hold.
/// </summary>
// See ADR-1643 decision 6.
internal static class TokenProfileClaims
{
    /// <summary>
    /// The number of random bytes of a generated <c>jti</c>.
    /// </summary>
    private const int TokenIdSizeBytes = 16;

    /// <summary>
    /// The message of the exception thrown when a builder's lifetime is not positive.
    /// </summary>
    private const string LifetimeNotPositiveMessage = "The lifetime is not positive.";

    /// <summary>
    /// The message of the exception thrown when a builder's token would expire at or before the time it is issued.
    /// </summary>
    public const string ExpiresNotAfterIssuedMessage = "The token must expire after it is issued.";

    /// <summary>
    /// Computes the <c>exp</c> a builder writes, the time it issues the token plus the token's lifetime.
    /// </summary>
    /// <param name="issuedAt">The time the builder issues the token.</param>
    /// <param name="lifetime">The time from <paramref name="issuedAt"/> to the <c>exp</c> claim.</param>
    /// <param name="tokenName">The name of the token, such as <c>assertion</c>, that the message of the exception
    /// thrown past the largest time names.</param>
    /// <returns><paramref name="issuedAt"/> plus <paramref name="lifetime"/>.</returns>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="lifetime"/> is not positive or runs past the largest time.
    /// </exception>
    public static DateTimeOffset GetExpires(
        DateTimeOffset issuedAt,
        TimeSpan lifetime,
        string tokenName
    )
    {
        if (lifetime <= TimeSpan.Zero)
            throw new InvalidOperationException(LifetimeNotPositiveMessage);

        if (lifetime > DateTimeOffset.MaxValue - issuedAt)
            throw new InvalidOperationException(
                $"The {tokenName} would expire past the largest time."
            );

        return issuedAt + lifetime;
    }

    /// <summary>
    /// Gets the <c>jti</c> a builder writes.
    /// </summary>
    /// <param name="tokenId">The identifier the caller sets, or <see langword="null"/> to make a random one.</param>
    /// <returns>The caller's identifier, or the base64url text, without padding, of <see cref="TokenIdSizeBytes"/>
    /// random bytes, which are not sensitive because the token publishes them.</returns>
    /// <exception cref="InvalidOperationException"><paramref name="tokenId"/> is empty.</exception>
    // See ADR-1557 decision 1, which puts builders over NCode.Buffers in an abstractions package, and ADR-1713,
    // which takes random text from BinaryTextEncoding.CreateRandomString.
    public static string GetTokenId(string? tokenId)
    {
        if (tokenId is not null)
        {
            return tokenId.Length == 0
                ? throw new InvalidOperationException("The token identifier is empty.")
                : tokenId;
        }

        return BinaryTextEncoding.CreateRandomString(
            TokenIdSizeBytes,
            BinaryTextFormat.Base64UrlStrict
        );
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

    /// <summary>
    /// Copies the caller's extra claims, and checks that the copy holds no claim the builder writes and no claim the
    /// token must not hold, which the builder never writes.
    /// </summary>
    /// <param name="extraClaims">The caller's extra claims, or <see langword="null"/> for none.</param>
    /// <param name="builderClaimNames">The names of the claims the builder writes.</param>
    /// <param name="prohibitedClaimNames">The names of the claims the token must not hold.</param>
    /// <param name="tokenName">The name of the token with its article, such as <c>a logout token</c>, that the message
    /// of the exception thrown for a claim of <paramref name="prohibitedClaimNames"/> names.</param>
    /// <returns>A new ordinal dictionary that holds the extra claims.</returns>
    /// <exception cref="InvalidOperationException">
    /// <paramref name="extraClaims"/> holds a claim that the builder writes or that the token must not hold.
    /// </exception>
    public static Dictionary<string, object> CopyExtraClaims(
        IReadOnlyDictionary<string, object>? extraClaims,
        ImmutableArray<string> builderClaimNames,
        ImmutableArray<string> prohibitedClaimNames,
        string tokenName
    )
    {
        var claims = CopyExtraClaims(extraClaims, builderClaimNames);

        foreach (var claimName in prohibitedClaimNames)
        {
            if (claims.ContainsKey(claimName))
                throw new InvalidOperationException(
                    $"The extra payload claims hold the '{claimName}' claim, which {tokenName} must not hold."
                );
        }

        return claims;
    }

    /// <summary>
    /// Copies the authorization parameters a builder takes, and checks that the copy holds no empty name, no
    /// <see langword="null"/> value and no claim the builder writes.
    /// </summary>
    /// <param name="parameters">The parameters to copy.</param>
    /// <param name="parameterKind">The kind of the parameters, <c>request</c> or <c>response</c>, that the messages of
    /// the exceptions name.</param>
    /// <param name="builderClaimNames">The names of the claims the builder writes.</param>
    /// <param name="paramName">The name of the builder's argument that holds <paramref name="parameters"/>, which the
    /// exceptions name.</param>
    /// <returns>The copy, which a later change to <paramref name="parameters"/> doesn't reach.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="parameters"/> holds an empty name, a
    /// <see langword="null"/> value or a claim that the builder writes.</exception>
    public static FrozenDictionary<string, object> CopyParameters(
        IReadOnlyDictionary<string, object> parameters,
        string parameterKind,
        ImmutableArray<string> builderClaimNames,
        string paramName
    )
    {
        ArgumentNullException.ThrowIfNull(parameters, paramName);

        var copy = parameters.ToFrozenDictionary(StringComparer.Ordinal);
        foreach (var (name, value) in copy)
        {
            if (name.Length == 0)
                throw new ArgumentException(
                    $"A {parameterKind} parameter name is empty.",
                    paramName
                );

            if (value is null)
                throw new ArgumentException(
                    $"The {parameterKind} parameter '{name}' is null.",
                    paramName
                );
        }

        foreach (var claimName in builderClaimNames)
        {
            if (copy.ContainsKey(claimName))
                throw new ArgumentException(
                    $"The {parameterKind} parameters hold the '{claimName}' claim, which the builder writes.",
                    paramName
                );
        }

        return copy;
    }

    /// <summary>
    /// Copies the subject claims that a builder takes, so a later change to the caller's collection doesn't reach
    /// the token.
    /// </summary>
    /// <param name="claims">The subject claims, or <see langword="null"/> for none.</param>
    /// <param name="paramName">The name of the builder's property, which the exception names.</param>
    /// <returns>The copy, or <see langword="null"/> when <paramref name="claims"/> is <see langword="null"/>.</returns>
    /// <exception cref="ArgumentException"><paramref name="claims"/> holds a <see langword="null"/> claim.</exception>
    public static IReadOnlyCollection<Claim>? CopySubjectClaims(
        IReadOnlyCollection<Claim>? claims,
        string paramName
    )
    {
        if (claims is null)
            return null;

        foreach (var claim in claims)
        {
            if (claim is null)
                throw new ArgumentException("The subject claims hold a null claim.", paramName);
        }

        return claims.ToImmutableArray();
    }
}
