// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts a token hash claim, such as <c>at_hash</c> or <c>c_hash</c>, is the hash of
/// <see cref="Value"/> with the hash function of the token's <c>alg</c> (OpenID Connect Core 1.0 §3.1.3.6 and
/// §3.3.2.10). Another value, or a missing claim unless <see cref="RequireClaim"/> is <see langword="false"/>, fails
/// with <see cref="FailureCode"/>; a claim that isn't a JSON string, <c>null</c> included, with
/// <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1643 decision 5, ADR-1644, ADR-1646 decision 2 and ADR-1684.
[PublicAPI]
public sealed record TokenHashRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TokenHashRequirement"/> record with the token hash claim, the
    /// value it covers and the code the requirement fails with.
    /// </summary>
    /// <param name="claimName">The name of the token hash claim, such as <c>at_hash</c>.</param>
    /// <param name="value">The value the claim covers, such as the access token.</param>
    /// <param name="failureCode">The code the requirement fails with.</param>
    /// <exception cref="ArgumentNullException"><paramref name="claimName"/>, <paramref name="value"/> or
    /// <paramref name="failureCode"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="claimName"/>, <paramref name="value"/> or
    /// <paramref name="failureCode"/> is empty.</exception>
    public TokenHashRequirement(string claimName, string value, string failureCode)
    {
        ArgumentException.ThrowIfNullOrEmpty(claimName);
        ArgumentException.ThrowIfNullOrEmpty(value);
        ArgumentException.ThrowIfNullOrEmpty(failureCode);

        ClaimName = claimName;
        Value = value;
        FailureCode = failureCode;
    }

    /// <summary>
    /// Gets the name of the token hash claim, such as <c>at_hash</c>.
    /// </summary>
    public string ClaimName { get; }

    /// <summary>
    /// Gets the value the claim covers, such as the access token.
    /// </summary>
    public string Value { get; }

    /// <summary>
    /// Gets the code the requirement fails with.
    /// </summary>
    public string FailureCode { get; }

    /// <summary>
    /// Gets a value indicating whether the token must carry the claim. The default is <see langword="true"/>. When it
    /// is <see langword="false"/>, a token without the claim satisfies the requirement, and a token with one must still
    /// match <see cref="Value"/>.
    /// </summary>
    // A safe default, as TokenTypeRequirement.RequireTokenType has (ADR-1645 decision 2).
    public bool RequireClaim { get; init; } = true;

    /// <summary>
    /// Writes the members to <see cref="object.ToString"/>'s text, leaving out <see cref="Value"/>, so an access
    /// token or a code never reaches a log of the requirements.
    /// </summary>
    /// <param name="builder">The builder that receives the members.</param>
    /// <returns><see langword="true"/>, since members were written.</returns>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("ClaimName = ").Append(ClaimName);
        builder.Append(", FailureCode = ").Append(FailureCode);
        builder.Append(", RequireClaim = ").Append(RequireClaim);
        return true;
    }
}
