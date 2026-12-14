// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose;
using NCode.Jose.Json;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="TokenTypeRequirement"/> by asserting the <c>typ</c> JOSE header matches an allowed media type.
/// </summary>
internal sealed class TokenTypeRequirementHandler : JwtValidationHandler<TokenTypeRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        TokenTypeRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var header = context.DecodedJwt.Header;
        if (
            !header.TryGetPropertyValue<string>(JoseClaimNames.Header.Typ, out var tokenType)
            || string.IsNullOrEmpty(tokenType)
        )
        {
            // See ADR-1645 decision 2: a profile whose specification permits an untyped token accepts one.
            if (!requirement.RequireTokenType)
            {
                context.Succeed(requirement);
                return ValueTask.CompletedTask;
            }

            context.Fail(
                JwtValidationFailureCodes.InvalidTokenType,
                "The 'typ' header parameter is missing."
            );
            return ValueTask.CompletedTask;
        }

        // The requirement's set compares its types as media types, so the header's value is looked up as it is.
        if (!requirement.ValidTokenTypes.Contains(tokenType))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidTokenType,
                $"The 'typ' header parameter '{tokenType}' is invalid because it does not match any of the expected token types."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
