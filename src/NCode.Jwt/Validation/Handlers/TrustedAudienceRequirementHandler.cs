// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Text.Json;
using NCode.Jose;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="TrustedAudienceRequirement"/> by asserting every value of the <c>aud</c> claim is one of the
/// audiences the caller trusts.
/// </summary>
// See ADR-1641 decision 3 and ADR-1643 decision 5.
internal sealed class TrustedAudienceRequirementHandler
    : JwtValidationHandler<TrustedAudienceRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        TrustedAudienceRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var payload = context.DecodedJwt.Payload;
        if (!payload.TryGetProperty(JoseClaimNames.Payload.Aud, out var audience))
        {
            context.Fail(JwtValidationFailureCodes.InvalidAudience, "The claim 'aud' is missing.");
            return ValueTask.CompletedTask;
        }

        var trustedAudiences = requirement.TrustedAudiences.ToFrozenSet(StringComparer.Ordinal);
        if (!AreTrusted(audience, trustedAudiences))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidAudience,
                "The claim 'aud' holds an audience that is not trusted."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Determines whether every audience in the <c>aud</c> claim, a string or an array of strings, is trusted.
    /// </summary>
    /// <param name="audience">The value of the <c>aud</c> claim.</param>
    /// <param name="trustedAudiences">The audiences the caller trusts.</param>
    /// <returns><see langword="true"/> when every audience is trusted; otherwise, <see langword="false"/>.</returns>
    private static bool AreTrusted(JsonElement audience, FrozenSet<string> trustedAudiences)
    {
        if (audience.ValueKind != JsonValueKind.Array)
        {
            return IsTrusted(audience, trustedAudiences);
        }

        foreach (var element in audience.EnumerateArray())
        {
            if (!IsTrusted(element, trustedAudiences))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Determines whether a single audience is a string the caller trusts.
    /// </summary>
    /// <param name="audience">One value of the <c>aud</c> claim.</param>
    /// <param name="trustedAudiences">The audiences the caller trusts.</param>
    /// <returns><see langword="true"/> when the audience is a trusted string; otherwise, <see langword="false"/>.</returns>
    private static bool IsTrusted(JsonElement audience, FrozenSet<string> trustedAudiences)
    {
        if (audience.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var value = audience.GetString() ?? string.Empty;
        return trustedAudiences.Contains(value);
    }
}
