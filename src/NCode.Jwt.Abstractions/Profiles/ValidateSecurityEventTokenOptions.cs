// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Profiles;

/// <summary>
/// Provides the optional values of a security event token's validation: the event types the token must hold.
/// </summary>
// See ADR-1643 decision 2.
[PublicAPI]
public sealed class ValidateSecurityEventTokenOptions
{
    /// <summary>
    /// Gets or sets the event type URIs that the token's <c>events</c> claim must hold, or <see langword="null"/> (the
    /// default) to accept a token that holds at least one event of any type.
    /// </summary>
    public IReadOnlyCollection<string>? RequiredEventTypes { get; set; }
}
