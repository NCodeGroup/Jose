// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jose.Json;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="AuthenticationTimeRequirement"/> by asserting the <c>auth_time</c> claim is a NumericDate no
/// older than the maximum age plus the clock skew.
/// </summary>
// See ADR-1643 decision 5, ADR-1644 and ADR-1646 decision 2.
internal sealed class AuthenticationTimeRequirementHandler
    : JwtValidationHandler<AuthenticationTimeRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        AuthenticationTimeRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var payload = context.DecodedJwt.Payload;
        if (
            !payload.TryGetProperty(JoseClaimNames.Payload.AuthTime, out var claim)
            || claim.IsNullOrUndefined()
        )
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidAuthTime,
                "The claim 'auth_time' is missing."
            );
            return ValueTask.CompletedTask;
        }

        if (!claim.TryGetNumericDate(out var authTime))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                "The claim 'auth_time' is not a valid NumericDate."
            );
            return ValueTask.CompletedTask;
        }

        var latestAuthTime = ClockSkewBounds.GetLatestEnd(authTime, requirement.MaxAge);
        var latestAccepted = ClockSkewBounds.GetLatestEnd(latestAuthTime, requirement.ClockSkew);
        if (context.TimeProvider.GetUtcNow() > latestAccepted)
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidAuthTime,
                $"The end-user authenticated at '{authTime:O}', longer ago than the maximum age allows."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
