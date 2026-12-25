// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the optional values of a security event token's validation: the event types the token must hold.
/// </summary>
/// <seealso href="/guides/issue-and-validate-security-event-tokens/"/>
// See ADR-1643 decision 2 and ADR-1686.
[PublicAPI]
public sealed class ValidateSecurityEventTokenOptions
{
    /// <summary>
    /// Gets or sets the event type URIs that the token's <c>events</c> claim must hold, or <see langword="null"/> (the
    /// default) to accept a token that holds at least one event of any type. The collection is copied when it is set.
    /// </summary>
    public IReadOnlyCollection<string>? RequiredEventTypes
    {
        get;
        set => field = value?.ToImmutableArray();
    }
}
