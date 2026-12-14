// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jwt.Profiles;

namespace NCode.Jwt.Validation;

/// <summary>
/// Handles <see cref="SecurityEventsRequirement"/> by asserting the <c>events</c> claim is a well-formed object that
/// holds an event, and each event the requirement names.
/// </summary>
// See ADR-1643 decision 5 and ADR-1644.
internal class SecurityEventsRequirementHandler : JwtValidationHandler<SecurityEventsRequirement>
{
    /// <inheritdoc />
    protected override ValueTask HandleRequirementAsync(
        JwtValidationContext context,
        SecurityEventsRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!context.DecodedJwt.TryGetSecurityEvents(out var events))
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidEvents,
                "The claim 'events' is missing, or is not a JSON object of event objects each named once."
            );
            return ValueTask.CompletedTask;
        }

        if (events.Count == 0)
        {
            context.Fail(
                JwtValidationFailureCodes.InvalidEvents,
                "The claim 'events' holds no event."
            );
            return ValueTask.CompletedTask;
        }

        foreach (var eventType in requirement.RequiredEventTypes)
        {
            if (events.ContainsKey(eventType))
                continue;

            context.Fail(
                JwtValidationFailureCodes.InvalidEvents,
                $"The claim 'events' lacks the event '{eventType}'."
            );
            return ValueTask.CompletedTask;
        }

        context.Succeed(requirement);
        return ValueTask.CompletedTask;
    }
}
