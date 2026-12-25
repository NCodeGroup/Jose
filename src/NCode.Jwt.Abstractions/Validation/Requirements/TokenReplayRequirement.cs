// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that refuses a JSON Web Token (JWT) presented before: the token must carry a non-empty string
/// <c>iss</c> and <c>jti</c>, and the registered <c>NCode.Jose.Replay.IReplayCache</c> must not hold them yet. It is
/// judged after every other requirement, so a token another check refuses takes no entry, and it needs a
/// <see cref="TokenLifetimeRequirement"/> that requires <c>exp</c>, which ends the entry.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1629 and ADR-1716.
[PublicAPI]
public sealed record TokenReplayRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Gets the partition of the replay cache, such as a tenant, that records the token, or <see langword="null"/> for
    /// the unpartitioned cache. A token recorded in one partition is not refused in another. The default value is
    /// <see langword="null"/>.
    /// </summary>
    public string? Partition { get; init; }
}
