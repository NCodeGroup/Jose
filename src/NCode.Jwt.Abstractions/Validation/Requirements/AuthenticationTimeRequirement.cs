// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts the <c>auth_time</c> claim, the time the end-user authenticated, is no older than
/// <see cref="MaxAge"/> plus <see cref="ClockSkew"/>, as a <c>max_age</c> request parameter asks (OpenID Connect Core
/// 1.0 §3.1.2.1 and §3.1.3.7). A missing or too old <c>auth_time</c> fails with
/// <see cref="JwtValidationFailureCodes.InvalidAuthTime"/>, and one that isn't a NumericDate with
/// <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
/// </summary>
/// <param name="MaxAge">The <c>max_age</c> the caller sent: the longest time since the end-user authenticated. It must
/// not be negative.</param>
/// <param name="ClockSkew">The clock skew the check allows. It must not be negative.</param>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1643 decision 5, ADR-1644 and ADR-1646 decision 2.
[PublicAPI]
public sealed record AuthenticationTimeRequirement(TimeSpan MaxAge, TimeSpan ClockSkew)
    : IJwtValidationRequirement;
