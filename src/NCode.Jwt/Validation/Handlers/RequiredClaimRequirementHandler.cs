// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose.Json;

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
        if (!payload.TryGetProperty(requirement.ClaimName, out var claim) || IsMissing(claim))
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

    /// <summary>
    /// Determines whether a claim's value counts as missing: <c>null</c>, undefined or an empty string.
    /// </summary>
    /// <param name="claim">The claim's value.</param>
    /// <returns><see langword="true"/> when the claim counts as missing; otherwise, <see langword="false"/>.</returns>
    private static bool IsMissing(JsonElement claim) =>
        claim.IsNullOrUndefined()
        || (claim.ValueKind == JsonValueKind.String && claim.ValueEquals(string.Empty));
}
