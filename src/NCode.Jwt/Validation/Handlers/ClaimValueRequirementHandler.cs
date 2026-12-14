// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Text.Json;
using NCode.Jose.Json;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="ClaimValueRequirement"/> by asserting the configured claim exists with an allowed value. The
/// claim's value is a JSON string, or, when the requirement allows a collection, an array of strings; any other value
/// fails, whatever its text.
/// </summary>
internal sealed class ClaimValueRequirementHandler : JwtValidationHandler<ClaimValueRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        ClaimValueRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var claims = requirement.UsePayload
            ? context.DecodedJwt.Payload
            : context.DecodedJwt.Header;

        if (!claims.TryGetProperty(requirement.ClaimName, out var property))
        {
            context.Fail(
                requirement.FailureCode,
                $"The claim '{requirement.ClaimName}' is missing."
            );
            return ValueTask.CompletedTask;
        }

        if (property.IsNullOrUndefined())
        {
            context.Fail(requirement.FailureCode, $"The claim '{requirement.ClaimName}' is null.");
            return ValueTask.CompletedTask;
        }

        if (property.ValueKind == JsonValueKind.Array)
        {
            if (!requirement.AllowCollection)
            {
                context.Fail(
                    requirement.FailureCode,
                    $"The claim '{requirement.ClaimName}' does not allow multiple values."
                );
                return ValueTask.CompletedTask;
            }

            // The claim's values must be strings, as RFC 7519 §4.1 makes iss, sub and aud StringOrURI values: a value
            // of another JSON kind is malformed, so the claim fails closed instead of being compared by its text.
            if (!AreStrings(property))
            {
                context.Fail(
                    requirement.FailureCode,
                    $"The claim '{requirement.ClaimName}' holds a value that is not a string."
                );
                return ValueTask.CompletedTask;
            }

            // A multi-valued claim is valid when it contains at least one of the valid values; extra values are
            // permitted (RFC 7519 §4.1.3 audience semantics).
            if (!ContainsValidValue(property, requirement.ValidValues))
            {
                context.Fail(
                    requirement.FailureCode,
                    $"The claim '{requirement.ClaimName}' is invalid because it does not contain any of the valid values."
                );
                return ValueTask.CompletedTask;
            }
        }
        else if (property.ValueKind != JsonValueKind.String)
        {
            context.Fail(
                requirement.FailureCode,
                $"The claim '{requirement.ClaimName}' is not a string."
            );
            return ValueTask.CompletedTask;
        }
        else if (!IsValidValue(property, requirement.ValidValues))
        {
            context.Fail(
                requirement.FailureCode,
                $"The claim '{requirement.ClaimName}' is invalid because it does not contain any of the valid values."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Determines whether every value of a multi-valued claim is a JSON string.
    /// </summary>
    /// <param name="claim">The claim's value, a JSON array.</param>
    /// <returns><see langword="true"/> when every value is a string; otherwise, <see langword="false"/>.</returns>
    private static bool AreStrings(JsonElement claim)
    {
        foreach (var element in claim.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.String)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Determines whether a multi-valued claim, an array of strings, holds at least one of the valid values.
    /// </summary>
    /// <param name="claim">The claim's value, a JSON array of strings.</param>
    /// <param name="validValues">The requirement's valid values.</param>
    /// <returns><see langword="true"/> when a value is valid; otherwise, <see langword="false"/>.</returns>
    private static bool ContainsValidValue(JsonElement claim, FrozenSet<string> validValues)
    {
        foreach (var element in claim.EnumerateArray())
        {
            if (IsValidValue(element, validValues))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Determines whether a JSON string is one of the valid values, compared ordinally.
    /// </summary>
    /// <param name="value">The value, a JSON string.</param>
    /// <param name="validValues">The requirement's valid values.</param>
    /// <returns><see langword="true"/> when the value is valid; otherwise, <see langword="false"/>.</returns>
    private static bool IsValidValue(JsonElement value, FrozenSet<string> validValues)
    {
        var text = value.GetString() ?? string.Empty;
        return validValues.Contains(text);
    }
}
