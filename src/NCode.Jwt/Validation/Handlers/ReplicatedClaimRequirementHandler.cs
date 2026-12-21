// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="ReplicatedClaimRequirement"/> by asserting that the claim the JWE header of a Nested JWT
/// replicates, when the header carries it, is identical to the payload's claim of the same name.
/// </summary>
// See ADR-1710.
internal class ReplicatedClaimRequirementHandler : JwtValidationHandler<ReplicatedClaimRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        ReplicatedClaimRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var decodedJwt = context.DecodedJwt;
        if (!IsIdentical(decodedJwt.EncryptionHeader, decodedJwt.Payload, requirement.ClaimName))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidReplicatedClaim,
                $"The '{requirement.ClaimName}' the JWE header replicates is not the payload's claim."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Determines whether the JWE header's member of a claim's name, when it has one, is identical to the payload's
    /// claim.
    /// </summary>
    /// <param name="encryptionHeader">The JWE header of a Nested JWT, or <see langword="null"/> for a token that isn't
    /// encrypted.</param>
    /// <param name="payload">The token's claims set.</param>
    /// <param name="claimName">The name of the claim the header may replicate.</param>
    /// <returns><see langword="true"/> when there is no JWE header, the header has no member of the name, or the
    /// payload's claim of the name has an equal JSON value; otherwise, <see langword="false"/>.</returns>
    // RFC 7519 §5.3: the recipient SHOULD verify that a claim the JWE header replicates is identical to the claim, so a
    // replica of a claim the payload lacks is never identical.
    private static bool IsIdentical(
        JsonElement? encryptionHeader,
        JsonElement payload,
        string claimName
    )
    {
        if (
            encryptionHeader is not { } header
            || !header.TryGetProperty(claimName, out var replica)
        )
            return true;

        return payload.TryGetProperty(claimName, out var claim)
            && JsonElement.DeepEquals(replica, claim);
    }
}
