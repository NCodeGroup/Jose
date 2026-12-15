// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Jwt.Validation;

// See ADR-1688 decision 1.
/// <summary>
/// Holds what one JWT validation reads from its <see cref="JwtValidationParameters"/> when it starts, which its checks,
/// its decoding and its handlers take in place of reading the parameters again.
/// </summary>
/// <param name="Parameters">The parameters the validation was given, for the values it reads where it uses them.</param>
/// <param name="ClockSkew">The parameters' clock skew, read once.</param>
/// <param name="Requirements">A copy of the parameters' requirements, made once.</param>
internal readonly record struct JwtValidationSnapshot(
    JwtValidationParameters Parameters,
    TimeSpan ClockSkew,
    IReadOnlyCollection<IJwtValidationRequirement> Requirements
)
{
    /// <summary>
    /// Reads the clock skew of <paramref name="parameters"/> and copies their requirements.
    /// </summary>
    /// <param name="parameters">The parameters the validation was given.</param>
    /// <returns>The snapshot, whose clock skew and requirements no later change to <paramref name="parameters"/>
    /// changes.</returns>
    public static JwtValidationSnapshot Capture(JwtValidationParameters parameters)
    {
        IReadOnlyCollection<IJwtValidationRequirement> requirements = [.. parameters.Requirements];
        return new JwtValidationSnapshot(parameters, parameters.ClockSkew, requirements);
    }
}
