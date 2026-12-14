// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose;
using NCode.Jwt.Profiles;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="StatusListTokenRequirement"/> by asserting that the <c>status_list</c> claim, when it is an
/// object, has a <c>bits</c> member of 1, 2, 4 or 8 and a base64url <c>lst</c> member, and that a <c>ttl</c> claim,
/// when present, is a positive whole number of seconds that a <see cref="TimeSpan"/> holds
/// (draft-ietf-oauth-status-list-21 §5.1). A token without a <c>status_list</c> object is left to another
/// requirement to report.
/// </summary>
// See ADR-1650 and ADR-1651 decision 3.
internal sealed class StatusListTokenRequirementHandler
    : JwtValidationHandler<StatusListTokenRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        StatusListTokenRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var payload = context.DecodedJwt.Payload;
        if (
            !payload.TryGetProperty(JoseClaimNames.Payload.StatusList, out var statusList)
            || statusList.ValueKind != JsonValueKind.Object
        )
        {
            // Another requirement reports a missing or malformed status_list claim.
            return ValueTask.CompletedTask;
        }

        if (!JwtStatusListClaims.TryReadStatusList(statusList, out _, out _, out var failureReason))
        {
            context.Fail(JwtValidationFailureCodes.InvalidStatusList, failureReason);
            return ValueTask.CompletedTask;
        }

        if (!JwtStatusListClaims.TryReadTimeToLive(payload, out _))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                JwtStatusListClaims.InvalidTimeToLiveReason
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
