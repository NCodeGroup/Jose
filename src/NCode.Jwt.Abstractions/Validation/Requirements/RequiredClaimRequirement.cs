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
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1643 decision 5, ADR-1644 and ADR-1684.
[PublicAPI]
public sealed record RequiredClaimRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RequiredClaimRequirement"/> record with the name of the payload
    /// claim that must be present.
    /// </summary>
    /// <param name="claimName">The name of the payload claim that must be present.</param>
    /// <exception cref="ArgumentNullException"><paramref name="claimName"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="claimName"/> is empty.</exception>
    public RequiredClaimRequirement(string claimName)
    {
        ArgumentException.ThrowIfNullOrEmpty(claimName);

        ClaimName = claimName;
    }

    /// <summary>
    /// Gets the name of the payload claim that must be present.
    /// </summary>
    public string ClaimName { get; }

    /// <summary>
    /// Gets the JSON kind the claim's value must have, such as <see cref="JsonValueKind.String"/> or
    /// <see cref="JsonValueKind.Object"/>, or <see langword="null"/> (the default) for a value of any kind.
    /// </summary>
    public JsonValueKind? ValueKind { get; init; }
}
