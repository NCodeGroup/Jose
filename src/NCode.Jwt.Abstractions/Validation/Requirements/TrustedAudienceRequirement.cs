// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts every value of the <c>aud</c> claim is one of <see cref="TrustedAudiences"/>, so a token
/// that also names an audience the caller doesn't trust is refused (OpenID Connect Core 1.0 §3.1.3.7). A missing
/// <c>aud</c>, or one that holds an untrusted or non-string value, fails with
/// <see cref="JwtValidationFailureCodes.InvalidAudience"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1641 decision 3 and ADR-1643 decision 5.
[PublicAPI]
public sealed record TrustedAudienceRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TrustedAudienceRequirement"/> record with the audiences the caller
    /// trusts, which it reads once into a copy that it checks and keeps as <see cref="TrustedAudiences"/>.
    /// </summary>
    /// <param name="trustedAudiences">The audiences the caller trusts, its own identifier included.</param>
    /// <exception cref="ArgumentNullException"><paramref name="trustedAudiences"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="trustedAudiences"/> is empty or holds a
    /// <see langword="null"/> or empty audience.</exception>
    public TrustedAudienceRequirement(IReadOnlyCollection<string> trustedAudiences)
    {
        ArgumentNullException.ThrowIfNull(trustedAudiences);

        // See ADR-1682 decision 1: one read of the caller's collection is checked and kept, so a collection that
        // changes between two reads can't leave the requirement empty or holding a null or empty audience.
        string[] audiences = [.. trustedAudiences];
        if (audiences.Length == 0)
        {
            throw new ArgumentException("No trusted audience is given.", nameof(trustedAudiences));
        }

        foreach (var audience in audiences)
        {
            if (string.IsNullOrEmpty(audience))
            {
                throw new ArgumentException(
                    "A trusted audience is null or empty.",
                    nameof(trustedAudiences)
                );
            }
        }

        TrustedAudiences = audiences.ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary>
    /// Gets the audiences the caller trusts, its own identifier included, compared ordinally.
    /// </summary>
    public FrozenSet<string> TrustedAudiences { get; }
}
