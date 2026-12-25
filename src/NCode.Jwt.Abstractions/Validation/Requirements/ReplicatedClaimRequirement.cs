// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts a claim the JWE header of a Nested JSON Web Token (JWT) replicates is identical to the
/// payload's claim of the same name (<c>RFC 7519</c> §5.3). A header member of the name whose JSON value isn't equal to
/// the payload's, or that the payload doesn't carry, fails with
/// <see cref="JwtValidationFailureCodes.InvalidReplicatedClaim"/>. A token whose JWE header doesn't carry the member,
/// and a token that isn't encrypted, pass.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1710.
[PublicAPI]
public sealed record ReplicatedClaimRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ReplicatedClaimRequirement"/> record with the name of the claim the
    /// JWE header may replicate.
    /// </summary>
    /// <param name="claimName">The name of the claim the JWE header may replicate.</param>
    /// <exception cref="ArgumentNullException"><paramref name="claimName"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="claimName"/> is empty.</exception>
    public ReplicatedClaimRequirement(string claimName)
    {
        ArgumentException.ThrowIfNullOrEmpty(claimName);

        ClaimName = claimName;
    }

    /// <summary>
    /// Gets the name of the claim the JWE header may replicate.
    /// </summary>
    public string ClaimName { get; }
}
