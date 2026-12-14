// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="RequiredClaimRequirement"/> by asserting a claim is present in the payload, and, when the
/// requirement sets a JSON kind, that its value has that kind.
/// </summary>
// See ADR-1643 decision 5 and ADR-1644.
internal sealed class RequiredClaimRequirementHandler
    : JwtValidationHandler<RequiredClaimRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        RequiredClaimRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var payload = context.DecodedJwt.Payload;
        if (
            !payload.TryGetProperty(requirement.ClaimName, out var claim)
            || ClaimValues.IsNullOrEmpty(claim)
        )
        {
            context.Fail(
                JwtValidationFailureCodes.MissingRequiredClaim,
                $"The claim '{requirement.ClaimName}' is missing."
            );
            return ValueTask.CompletedTask;
        }

        if (requirement.ValueKind is { } valueKind && claim.ValueKind != valueKind)
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                $"The claim '{requirement.ClaimName}' is not a JSON {valueKind}."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
