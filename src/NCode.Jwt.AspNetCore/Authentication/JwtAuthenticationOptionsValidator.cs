// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Options;
using NCode.Jose;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Authentication;

// See ADR-1622 decision 4, ADR-1626 decision 5 and ADR-1659 decisions 2 and 3.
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
    /// signature algorithms, a token lifetime that requires an expiration time, the issuer and the audience; and a
    /// failure for each negative clock skew, negative maximum age or maximum lifetime of zero or less they carry, which
    /// the JWT validator would throw for on every token.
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

        AddClockSkewFailures(schemeKind, name, parameters, failures);
        AddMaximumFailures(schemeKind, name, parameters, failures);
    }

    /// <summary>
    /// Adds a failure for each <see cref="AuthenticationTimeRequirement"/> among the validation parameters of a scheme
    /// whose maximum age is negative, and one for each <see cref="TokenLifetimeRequirement"/> whose maximum lifetime is
    /// zero or less. The JWT validator throws for each such maximum on every token, so the host refuses them when it
    /// starts instead.
    /// </summary>
    /// <param name="schemeKind">The kind of the scheme that the failures name, such as <c>JWT</c>.</param>
    /// <param name="name">The name of the scheme that the failures name.</param>
    /// <param name="parameters">The validation parameters to check.</param>
    /// <param name="failures">The list that receives a failure for each maximum that refuses every token.</param>
    // See ADR-1671 decision 4.
    private static void AddMaximumFailures(
        string schemeKind,
        string? name,
        JwtValidationParameters parameters,
        List<string> failures
    )
    {
        foreach (var requirement in parameters.Requirements)
        {
            if (
                requirement is AuthenticationTimeRequirement { MaxAge: var maxAge }
                && maxAge < TimeSpan.Zero
            )
            {
                failures.Add(
                    $"The {schemeKind} authentication scheme '{name}' states an AuthenticationTimeRequirement whose MaxAge is {maxAge}: set its MaxAge to zero or more."
                );
            }

            if (
                requirement is TokenLifetimeRequirement { MaxLifetime: { } maxLifetime }
                && maxLifetime <= TimeSpan.Zero
            )
            {
                failures.Add(
                    $"The {schemeKind} authentication scheme '{name}' states a TokenLifetimeRequirement whose MaxLifetime is {maxLifetime}: set it to more than zero, or leave it unset."
                );
            }
        }
    }

    /// <summary>
    /// Adds a failure for a negative clock skew of the validation parameters of a scheme, and one for each requirement
    /// among them whose clock skew is negative. The JWT validator throws for each such skew on every token, so the
    /// host refuses them when it starts instead.
    /// </summary>
    /// <param name="schemeKind">The kind of the scheme that the failures name, such as <c>JWT</c>.</param>
    /// <param name="name">The name of the scheme that the failures name.</param>
    /// <param name="parameters">The validation parameters to check.</param>
    /// <param name="failures">The list that receives a failure for each negative clock skew.</param>
    private static void AddClockSkewFailures(
        string schemeKind,
        string? name,
        JwtValidationParameters parameters,
        List<string> failures
    )
    {
        var clockSkew = parameters.ClockSkew;
        if (clockSkew < TimeSpan.Zero)
        {
            failures.Add(
                $"The {schemeKind} authentication scheme '{name}' states a ClockSkew of {clockSkew}: set ValidationParameters.ClockSkew to zero or more."
            );
        }

        foreach (var requirement in parameters.Requirements)
        {
            if (
                TryGetClockSkew(requirement, out var requirementName, out var requirementSkew)
                && requirementSkew < TimeSpan.Zero
            )
            {
                failures.Add(
                    $"The {schemeKind} authentication scheme '{name}' states a {requirementName} whose ClockSkew is {requirementSkew}: set its ClockSkew to zero or more."
                );
            }
        }
    }

    /// <summary>
    /// Gets the clock skew of a requirement that carries one: a <see cref="TokenLifetimeRequirement"/>, a
    /// <see cref="CertificateLifetimeRequirement"/> or an <see cref="AuthenticationTimeRequirement"/>.
    /// </summary>
    /// <param name="requirement">The requirement to read.</param>
    /// <param name="requirementName">The name of the requirement's type, when it carries a clock skew.</param>
    /// <param name="clockSkew">The requirement's clock skew, when it carries one.</param>
    /// <returns><see langword="true"/> when the requirement carries a clock skew.</returns>
    private static bool TryGetClockSkew(
        IJwtValidationRequirement requirement,
        [NotNullWhen(true)] out string? requirementName,
        out TimeSpan clockSkew
    )
    {
        switch (requirement)
        {
            case TokenLifetimeRequirement tokenLifetime:
                requirementName = nameof(TokenLifetimeRequirement);
                clockSkew = tokenLifetime.ClockSkew;
                return true;

            case CertificateLifetimeRequirement certificateLifetime:
                requirementName = nameof(CertificateLifetimeRequirement);
                clockSkew = certificateLifetime.ClockSkew;
                return true;

            case AuthenticationTimeRequirement authenticationTime:
                requirementName = nameof(AuthenticationTimeRequirement);
                clockSkew = authenticationTime.ClockSkew;
                return true;

            default:
                requirementName = null;
                clockSkew = TimeSpan.Zero;
                return false;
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
