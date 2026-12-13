// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Authentication;

// See ADR-1622 decision 4 and ADR-1626 decision 5.
/// <summary>
/// Refuses the options of a JWT authentication scheme whose validation parameters state too little.
/// </summary>
internal class JwtAuthenticationOptionsValidator : IValidateOptions<JwtAuthenticationOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JwtAuthenticationOptions options)
    {
        var failures = new List<string>();

        AddPolicyFailures("JWT", name, options.ValidationParameters, failures);

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Adds a failure for each part of the policy that the validation parameters of a scheme don't state: the
    /// signature algorithms, a token lifetime that requires an expiration time, the issuer and the audience.
    /// </summary>
    /// <param name="schemeKind">The kind of the scheme that the failures name, such as <c>JWT</c>.</param>
    /// <param name="name">The name of the scheme that the failures name.</param>
    /// <param name="parameters">The validation parameters to check.</param>
    /// <param name="failures">The list that receives a failure for each part that the parameters don't state.</param>
    public static void AddPolicyFailures(
        string schemeKind,
        string? name,
        JwtValidationParameters parameters,
        List<string> failures
    )
    {
        if (parameters.ValidSignatureAlgorithms is not { Count: > 0 })
        {
            failures.Add(
                $"The {schemeKind} authentication scheme '{name}' states no signature algorithms: set ValidationParameters.ValidSignatureAlgorithms."
            );
        }

        if (!HasLifetime(parameters.Requirements))
        {
            failures.Add(
                $"The {schemeKind} authentication scheme '{name}' states no token lifetime that requires an expiration time: call ValidationParameters.ValidateTokenLifeTime()."
            );
        }

        if (!HasPayloadClaim(parameters.Requirements, JoseClaimNames.Payload.Iss))
        {
            failures.Add(
                $"The {schemeKind} authentication scheme '{name}' states no issuer: call ValidationParameters.ValidateIssuer(...)."
            );
        }

        if (!HasPayloadClaim(parameters.Requirements, JoseClaimNames.Payload.Aud))
        {
            failures.Add(
                $"The {schemeKind} authentication scheme '{name}' states no audience: call ValidationParameters.ValidateAudience(...)."
            );
        }
    }

    /// <summary>
    /// Determines whether the requirements hold a token lifetime that requires an expiration time.
    /// </summary>
    /// <param name="requirements">The requirements to search.</param>
    /// <returns><see langword="true"/> when one requires an expiration time.</returns>
    private static bool HasLifetime(IReadOnlyList<IJwtValidationRequirement> requirements)
    {
        foreach (var requirement in requirements)
        {
            if (requirement is TokenLifetimeRequirement { RequireExpirationTime: true })
                return true;
        }

        return false;
    }

    /// <summary>
    /// Determines whether the requirements hold a requirement on a payload claim.
    /// </summary>
    /// <param name="requirements">The requirements to search.</param>
    /// <param name="claimName">The name of the payload claim.</param>
    /// <returns><see langword="true"/> when one requires a value of the payload claim.</returns>
    private static bool HasPayloadClaim(
        IReadOnlyList<IJwtValidationRequirement> requirements,
        string claimName
    )
    {
        foreach (var requirement in requirements)
        {
            if (
                requirement is ClaimValueRequirement { UsePayload: true } claim
                && string.Equals(claim.ClaimName, claimName, StringComparison.Ordinal)
            )
            {
                return true;
            }
        }

        return false;
    }
}
