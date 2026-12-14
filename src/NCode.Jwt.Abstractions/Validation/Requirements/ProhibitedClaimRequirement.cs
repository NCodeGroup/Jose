// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts a claim is absent from the JSON Web Token (JWT) payload. A token that carries the claim,
/// whatever its value, <c>null</c> included, fails with <see cref="JwtValidationFailureCodes.ProhibitedClaim"/>.
/// </summary>
/// <param name="ClaimName">The name of the claim the payload must not carry.</param>
// See ADR-1643 decision 5 and ADR-1644.
[PublicAPI]
public sealed record ProhibitedClaimRequirement(string ClaimName) : IJwtValidationRequirement;
