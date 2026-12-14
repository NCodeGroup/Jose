// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.Json;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="AnyRequiredClaimRequirement"/> by asserting the payload carries at least one of the claims, and
/// that each claim it carries is neither <c>null</c> nor empty and, when the requirement sets a JSON kind, has that
/// kind.
/// </summary>
// See ADR-1643 decision 5 and ADR-1644.
internal class AnyRequiredClaimRequirementHandler
    : JwtValidationHandler<AnyRequiredClaimRequirement>
{
    /// <summary>
    /// Determines whether a claim's value is <c>null</c>, undefined or an empty string.
    /// </summary>
    /// <param name="claim">The claim's value.</param>
    /// <returns><see langword="true"/> when the claim is null or empty; otherwise, <see langword="false"/>.</returns>
    private static bool IsNullOrEmpty(JsonElement claim) =>
        claim.IsNullOrUndefined()
        || (claim.ValueKind == JsonValueKind.String && claim.ValueEquals(string.Empty));

    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        AnyRequiredClaimRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var payload = context.DecodedJwt.Payload;
        var found = false;
        foreach (var claimName in requirement.ClaimNames)
        {
            if (!payload.TryGetProperty(claimName, out var claim))
                continue;

            if (IsNullOrEmpty(claim))
            {
                context.Fail(
                    JwtValidationFailureCodes.InvalidClaim,
                    $"The claim '{claimName}' is null or empty."
                );
                return ValueTask.CompletedTask;
            }

            if (requirement.ValueKind is { } valueKind && claim.ValueKind != valueKind)
            {
                context.Fail(
                    JwtValidationFailureCodes.InvalidClaim,
                    $"The claim '{claimName}' is not a JSON {valueKind}."
                );
                return ValueTask.CompletedTask;
            }

            found = true;
        }

        if (!found)
        {
            var claimNames = string.Join("', '", requirement.ClaimNames);
            context.Fail(
                JwtValidationFailureCodes.MissingRequiredClaim,
                $"None of the claims '{claimNames}' is present."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
