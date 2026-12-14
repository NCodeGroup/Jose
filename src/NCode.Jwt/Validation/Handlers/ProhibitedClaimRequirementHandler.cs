// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="ProhibitedClaimRequirement"/> by asserting the payload doesn't carry the claim.
/// </summary>
// See ADR-1643 decision 5 and ADR-1644.
internal class ProhibitedClaimRequirementHandler : JwtValidationHandler<ProhibitedClaimRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        ProhibitedClaimRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (context.DecodedJwt.Payload.TryGetProperty(requirement.ClaimName, out _))
        {
            context.Fail(
                JwtValidationFailureCodes.ProhibitedClaim,
                $"The claim '{requirement.ClaimName}' is prohibited."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
