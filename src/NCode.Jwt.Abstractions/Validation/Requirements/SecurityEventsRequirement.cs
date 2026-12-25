// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts the <c>events</c> claim of a security event token (<c>RFC 8417</c> §2.2) holds at least
/// one event and each of <see cref="RequiredEventTypes"/>: a JSON object whose members are event type URIs, each named
/// once, whose values are JSON objects. A token whose <c>events</c> claim is missing, is not such an object, is empty or
/// lacks a required event fails with <see cref="JwtValidationFailureCodes.InvalidEvents"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1643 decision 5 and ADR-1644.
[PublicAPI]
public sealed record SecurityEventsRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityEventsRequirement"/> record with the event types the token
    /// must hold, which it reads once into a copy that it checks and keeps as <see cref="RequiredEventTypes"/>.
    /// </summary>
    /// <param name="requiredEventTypes">The event type URIs the <c>events</c> claim must hold, or an empty collection to
    /// accept any one event.</param>
    /// <exception cref="ArgumentNullException"><paramref name="requiredEventTypes"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="requiredEventTypes"/> holds a <see langword="null"/> or empty event type.
    /// </exception>
    public SecurityEventsRequirement(IReadOnlyCollection<string> requiredEventTypes)
    {
        ArgumentNullException.ThrowIfNull(requiredEventTypes);

        // One read of the caller's collection is checked and kept, so a collection that changes between two reads
        // can't leave the requirement with an event type the check didn't see, or without one it did.
        string[] eventTypes = [.. requiredEventTypes];
        foreach (var eventType in eventTypes)
        {
            if (string.IsNullOrEmpty(eventType))
                throw new ArgumentException(
                    "An event type is null or empty.",
                    nameof(requiredEventTypes)
                );
        }

        RequiredEventTypes = eventTypes.ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary>
    /// Gets the event type URIs the <c>events</c> claim must hold, compared ordinally; empty to accept any one event.
    /// </summary>
    public FrozenSet<string> RequiredEventTypes { get; }
}
