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
// See ADR-1641 decision 3 and ADR-1643 decision 5.
[PublicAPI]
public sealed record TrustedAudienceRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TrustedAudienceRequirement"/> record with the audiences the caller
    /// trusts, which it copies once into <see cref="TrustedAudiences"/>.
    /// </summary>
    /// <param name="trustedAudiences">The audiences the caller trusts, its own identifier included.</param>
    /// <exception cref="ArgumentNullException"><paramref name="trustedAudiences"/> is <see langword="null"/>.</exception>
    public TrustedAudienceRequirement(IReadOnlyCollection<string> trustedAudiences)
    {
        ArgumentNullException.ThrowIfNull(trustedAudiences);

        TrustedAudiences = trustedAudiences.ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary>
    /// Gets the audiences the caller trusts, its own identifier included, compared ordinally.
    /// </summary>
    public FrozenSet<string> TrustedAudiences { get; }
}
