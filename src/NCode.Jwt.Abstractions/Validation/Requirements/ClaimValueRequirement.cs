// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using JetBrains.Annotations;

namespace NCode.Jwt.Validation;

/// <summary>
/// A requirement that asserts a claim exists in the JSON Web Token (JWT) as a JSON string that is one of
/// <see cref="ValidValues"/>, or, when <see cref="AllowCollection"/> is <see langword="true"/>, as an array of strings
/// that holds one of them. A value of any other JSON kind, such as a number or a boolean, fails with
/// <see cref="FailureCode"/> whatever its text.
/// </summary>
/// <seealso href="/guides/issue-and-validate-a-jwt/"/>
[PublicAPI]
public sealed record ClaimValueRequirement : IJwtValidationRequirement
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ClaimValueRequirement"/> record with the claim to check and its
    /// allowable values, which it reads once into a copy that it checks and keeps as <see cref="ValidValues"/>.
    /// </summary>
    /// <param name="claimName">The name of the claim to validate.</param>
    /// <param name="usePayload"><see langword="true"/> to check the payload claims; <see langword="false"/> to check
    /// the header claims.</param>
    /// <param name="allowCollection"><see langword="true"/> if the claim may be an array of values;
    /// <see langword="false"/> if it must be a single value.</param>
    /// <param name="validValues">The allowable values for the claim.</param>
    /// <exception cref="ArgumentNullException"><paramref name="claimName"/> or <paramref name="validValues"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="claimName"/> is empty, or <paramref name="validValues"/>
    /// is empty or holds a <see langword="null"/> value.</exception>
    public ClaimValueRequirement(
        string claimName,
        bool usePayload,
        bool allowCollection,
        IReadOnlyCollection<string> validValues
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(claimName);
        ArgumentNullException.ThrowIfNull(validValues);

        // See ADR-1671 decision 3: one read of the caller's collection is checked and kept, so a collection that
        // changes between two reads can't leave the requirement empty or holding a null value.
        string[] values = [.. validValues];
        if (values.Length == 0)
        {
            throw new ArgumentException("No valid value is given.", nameof(validValues));
        }

        foreach (var value in values)
        {
            if (value is null)
            {
                throw new ArgumentException("A valid value is null.", nameof(validValues));
            }
        }

        ClaimName = claimName;
        UsePayload = usePayload;
        AllowCollection = allowCollection;
        ValidValues = values.ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary>
    /// Gets the name of the claim to validate.
    /// </summary>
    public string ClaimName { get; }

    /// <summary>
    /// Gets a value indicating whether the requirement checks the payload claims (<see langword="true"/>) or the
    /// header claims (<see langword="false"/>).
    /// </summary>
    public bool UsePayload { get; }

    /// <summary>
    /// Gets a value indicating whether the claim may be an array of values (<see langword="true"/>) or must be a
    /// single value (<see langword="false"/>).
    /// </summary>
    public bool AllowCollection { get; }

    /// <summary>
    /// Gets the allowable values for the claim, compared ordinally.
    /// </summary>
    public FrozenSet<string> ValidValues { get; }

    /// <summary>
    /// Gets the machine-readable code the requirement fails with. The default is
    /// <see cref="JwtValidationFailureCodes.InvalidClaim"/>.
    /// </summary>
    public string FailureCode { get; init; } = JwtValidationFailureCodes.InvalidClaim;
}
