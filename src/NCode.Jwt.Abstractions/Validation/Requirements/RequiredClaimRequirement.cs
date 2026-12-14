// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts a claim is present in the JSON Web Token (JWT) payload, whatever its value. A claim that
/// is absent, <c>null</c> or an empty string fails with <see cref="JwtValidationFailureCodes.MissingRequiredClaim"/>,
/// and, when <see cref="ValueKind"/> is set, a claim of another JSON kind fails with
/// <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
/// </summary>
/// <param name="ClaimName">The name of the payload claim that must be present.</param>
// See ADR-1643 decision 5 and ADR-1644.
[PublicAPI]
public sealed record RequiredClaimRequirement(string ClaimName) : IJwtValidationRequirement
{
    /// <summary>
    /// Gets the JSON kind the claim's value must have, such as <see cref="JsonValueKind.String"/> or
    /// <see cref="JsonValueKind.Object"/>, or <see langword="null"/> (the default) for a value of any kind.
    /// </summary>
    public JsonValueKind? ValueKind { get; init; }
}
