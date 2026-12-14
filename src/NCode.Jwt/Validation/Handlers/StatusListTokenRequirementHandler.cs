// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Buffers;
using NCode.Jose;
using NCode.Jose.StatusLists;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="StatusListTokenRequirement"/> by asserting that the <c>status_list</c> claim, when it is an
/// object, has a <c>bits</c> member of 1, 2, 4 or 8 and a base64url <c>lst</c> member, and that a <c>ttl</c> claim,
/// when present, is a positive whole number (draft-ietf-oauth-status-list-21 §5.1). A token without a
/// <c>status_list</c> object is left to another requirement to report.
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

        if (
            !statusList.TryGetProperty(StatusListMemberNames.Bits, out var bits)
            || bits.ValueKind != JsonValueKind.Number
            || !bits.TryGetInt32(out var bitsValue)
            || bitsValue is not (1 or 2 or 4 or 8)
        )
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidStatusList,
                "The 'bits' member of the 'status_list' claim is not 1, 2, 4 or 8."
            );
            return ValueTask.CompletedTask;
        }

        if (
            !statusList.TryGetProperty(StatusListMemberNames.Lst, out var lst)
            || lst.ValueKind != JsonValueKind.String
            || lst.GetString() is not { } lstValue
            || !BinaryTextEncoding.IsValid(lstValue, BinaryTextFormat.Base64UrlStrict)
        )
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidStatusList,
                "The 'lst' member of the 'status_list' claim is not a base64url string."
            );
            return ValueTask.CompletedTask;
        }

        if (
            payload.TryGetProperty(JoseClaimNames.Payload.Ttl, out var ttl)
            && (
                ttl.ValueKind != JsonValueKind.Number
                || !ttl.TryGetInt64(out var ttlValue)
                || ttlValue <= 0
            )
        )
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                "The 'ttl' claim is not a positive whole number."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
