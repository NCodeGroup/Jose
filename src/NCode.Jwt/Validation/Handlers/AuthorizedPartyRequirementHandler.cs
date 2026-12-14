// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using NCode.Jose;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="AuthorizedPartyRequirement"/> by asserting the <c>azp</c> claim, when the token carries one, is
/// the client identifier.
/// </summary>
// See ADR-1641 decision 3, ADR-1643 decision 5 and ADR-1644.
internal sealed class AuthorizedPartyRequirementHandler
    : JwtValidationHandler<AuthorizedPartyRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        AuthorizedPartyRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var payload = context.DecodedJwt.Payload;
        if (!payload.TryGetProperty(JoseClaimNames.Payload.Azp, out var authorizedParty))
        {
            context.Succeed(requirement);
            return ValueTask.CompletedTask;
        }

        if (authorizedParty.ValueKind != JsonValueKind.String)
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidClaim,
                "The claim 'azp' is not a JSON string."
            );
            return ValueTask.CompletedTask;
        }

        if (!authorizedParty.ValueEquals(requirement.AuthorizedParty))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidAuthorizedParty,
                "The claim 'azp' is not the client identifier."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
