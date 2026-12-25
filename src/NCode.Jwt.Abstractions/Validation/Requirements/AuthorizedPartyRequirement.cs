// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts the <c>azp</c> (authorized party) claim, when the token carries one, is
/// <see cref="AuthorizedParty"/> (OpenID Connect Core 1.0 §3.1.3.7). A token without <c>azp</c> satisfies it; an
/// <c>azp</c> of another value fails with <see cref="JwtValidationFailureCodes.InvalidAuthorizedParty"/>, and one that
/// isn't a JSON string with <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1641 decision 3, ADR-1643 decision 5, ADR-1644 and ADR-1684.
[PublicAPI]
public sealed record AuthorizedPartyRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="AuthorizedPartyRequirement"/> record with the client identifier
    /// the <c>azp</c> claim must hold.
    /// </summary>
    /// <param name="authorizedParty">The client identifier the <c>azp</c> claim must hold.</param>
    /// <exception cref="ArgumentNullException"><paramref name="authorizedParty"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="authorizedParty"/> is empty.</exception>
    public AuthorizedPartyRequirement(string authorizedParty)
    {
        ArgumentException.ThrowIfNullOrEmpty(authorizedParty);

        AuthorizedParty = authorizedParty;
    }

    /// <summary>
    /// Gets the client identifier the <c>azp</c> claim must hold.
    /// </summary>
    public string AuthorizedParty { get; }
}
