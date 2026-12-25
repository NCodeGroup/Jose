// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts a claim is absent from the JSON Web Token (JWT) payload. A token that carries the claim,
/// whatever its value, <c>null</c> included, fails with <see cref="JwtValidationFailureCodes.ProhibitedClaim"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1643 decision 5, ADR-1644 and ADR-1684.
[PublicAPI]
public sealed record ProhibitedClaimRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ProhibitedClaimRequirement"/> record with the name of the claim
    /// the payload must not carry.
    /// </summary>
    /// <param name="claimName">The name of the claim the payload must not carry.</param>
    /// <exception cref="ArgumentNullException"><paramref name="claimName"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="claimName"/> is empty.</exception>
    public ProhibitedClaimRequirement(string claimName)
    {
        ArgumentException.ThrowIfNullOrEmpty(claimName);

        ClaimName = claimName;
    }

    /// <summary>
    /// Gets the name of the claim the payload must not carry.
    /// </summary>
    public string ClaimName { get; }
}
