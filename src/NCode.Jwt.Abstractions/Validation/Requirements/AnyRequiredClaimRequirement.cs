// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Text.Json;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts the JSON Web Token (JWT) payload carries at least one of several claims, such as the
/// <c>sub</c> or the <c>sid</c> of a logout token. A token that carries none fails with
/// <see cref="JwtValidationFailureCodes.MissingRequiredClaim"/>, and one whose claim is <c>null</c>, an empty string or,
/// when <see cref="ValueKind"/> is set, of another JSON kind with <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
// See ADR-1643 decision 5 and ADR-1644.
[PublicAPI]
public sealed record AnyRequiredClaimRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="AnyRequiredClaimRequirement"/> record with the claims of which the
    /// payload must carry at least one, which it copies once into <see cref="ClaimNames"/>.
    /// </summary>
    /// <param name="claimNames">The names of the claims, at least one of which the payload must carry.</param>
    /// <exception cref="ArgumentNullException"><paramref name="claimNames"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="claimNames"/> is empty, or holds a <see langword="null"/> or empty name.
    /// </exception>
    public AnyRequiredClaimRequirement(IReadOnlyCollection<string> claimNames)
    {
        ArgumentNullException.ThrowIfNull(claimNames);

        ImmutableArray<string> names = [.. claimNames];
        if (names.IsEmpty)
            throw new ArgumentException("No claim name is given.", nameof(claimNames));

        foreach (var name in names)
        {
            if (string.IsNullOrEmpty(name))
                throw new ArgumentException("A claim name is null or empty.", nameof(claimNames));
        }

        ClaimNames = names;
    }

    /// <summary>
    /// Gets the names of the claims, at least one of which the payload must carry.
    /// </summary>
    public ImmutableArray<string> ClaimNames { get; }

    /// <summary>
    /// Gets the JSON kind that the value of a claim the payload carries must have, such as
    /// <see cref="JsonValueKind.String"/>, or <see langword="null"/> (the default) for a value of any kind.
    /// </summary>
    public JsonValueKind? ValueKind { get; init; }
}
