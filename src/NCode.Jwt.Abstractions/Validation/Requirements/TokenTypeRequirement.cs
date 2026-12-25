// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts the JSON Web Token (JWT) carries an explicit <c>typ</c> JOSE header whose media type
/// matches any of <see cref="ValidTokenTypes"/>. This is the explicit-typing defense against token-substitution /
/// cross-JWT-confusion attacks recommended by <c>RFC 8725</c> §3.11 and mandated for JWT access tokens by
/// <c>RFC 9068</c> §4. Matching follows the media-type rules of <c>RFC 7515</c> §4.1.9 (the <c>application/</c> prefix
/// is optional and the comparison is case-insensitive).
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public sealed record TokenTypeRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TokenTypeRequirement"/> record with the allowable media types,
    /// which it reads once into a copy that it checks and keeps as <see cref="ValidTokenTypes"/>.
    /// </summary>
    /// <param name="validTokenTypes">The allowable values for the <c>typ</c> header.</param>
    /// <exception cref="ArgumentNullException"><paramref name="validTokenTypes"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="validTokenTypes"/> is empty or holds a
    /// <see langword="null"/> or empty value.</exception>
    public TokenTypeRequirement(IReadOnlyCollection<string> validTokenTypes)
    {
        ArgumentNullException.ThrowIfNull(validTokenTypes);

        // See ADR-1671 decision 3: one read of the caller's collection is checked and kept, so a collection that
        // changes between two reads can't leave the requirement empty or holding a null or empty value.
        string[] tokenTypes = [.. validTokenTypes];
        if (tokenTypes.Length == 0)
        {
            throw new ArgumentException("No token type is given.", nameof(validTokenTypes));
        }

        foreach (var tokenType in tokenTypes)
        {
            if (string.IsNullOrEmpty(tokenType))
            {
                throw new ArgumentException(
                    "A token type is null or empty.",
                    nameof(validTokenTypes)
                );
            }
        }

        ValidTokenTypes = tokenTypes.ToFrozenSet(TokenTypeComparer.Instance);
    }

    /// <summary>
    /// Gets the allowable values for the <c>typ</c> header, as given. The set compares them as media types: the
    /// <c>application/</c> prefix is optional and case is ignored, so a set given <c>at+jwt</c> contains
    /// <c>application/AT+JWT</c>.
    /// </summary>
    public FrozenSet<string> ValidTokenTypes { get; }

    /// <summary>
    /// Gets a value indicating whether the token must carry a <c>typ</c> header. The default is <see langword="true"/>.
    /// When it is <see langword="false"/>, a token without <c>typ</c> satisfies the requirement, and a token with one
    /// must still match <see cref="ValidTokenTypes"/>. Either way, a <c>typ</c> that is present but isn't a non-empty
    /// string fails.
    /// </summary>
    // See ADR-1645 decision 2.
    public bool RequireTokenType { get; init; } = true;
}
