// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Algorithms;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Profiles;

/// <summary>
/// Creates the validation parameters that the token profile tests add a profile's requirements to, and finds those
/// requirements.
/// </summary>
internal static class ProfileTestParameters
{
    /// <summary>
    /// Creates validation parameters that state the one signature algorithm the tests use.
    /// </summary>
    /// <returns>The new <see cref="JwtValidationParameters"/>.</returns>
    public static JwtValidationParameters Create() =>
        new() { ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.EcdsaSha256] };

    /// <summary>
    /// Creates validation parameters that state the one signature algorithm the tests use and a clock skew.
    /// </summary>
    /// <param name="clockSkew">The clock skew of the parameters.</param>
    /// <returns>The new <see cref="JwtValidationParameters"/>.</returns>
    public static JwtValidationParameters Create(TimeSpan clockSkew) =>
        new()
        {
            ValidSignatureAlgorithms = [AlgorithmNames.DigitalSignature.EcdsaSha256],
            ClockSkew = clockSkew,
        };

    /// <summary>
    /// Finds the single <see cref="ClaimValueRequirement"/> of a claim.
    /// </summary>
    /// <param name="parameters">The parameters that hold the requirements.</param>
    /// <param name="claimName">The name of the claim the requirement checks.</param>
    /// <returns>The requirement.</returns>
    public static ClaimValueRequirement GetClaimValueRequirement(
        JwtValidationParameters parameters,
        string claimName
    ) =>
        Assert.Single(parameters.Requirements.OfType<ClaimValueRequirement>(), requirement =>
            requirement.ClaimName == claimName
        );
}
