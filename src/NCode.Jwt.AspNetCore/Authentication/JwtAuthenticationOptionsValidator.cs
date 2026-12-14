// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Options;
using NCode.Jose;
using NCode.Jose.Algorithms;
using NCode.Jwt.Validation;

namespace NCode.Jwt.AspNetCore.Authentication;

/// <summary>
/// Refuses the options of a JWT authentication scheme whose validation parameters state too little, or name an
/// algorithm that isn't registered.
/// </summary>
/// <param name="algorithmCollectionProvider">The provider of the registered algorithms, which each algorithm the
/// validation parameters name must be one of.</param>
// See ADR-1622 decision 4, ADR-1626 decision 5, ADR-1659 decisions 2 and 3 and ADR-1671 decision 4.
internal class JwtAuthenticationOptionsValidator(
    IAlgorithmCollectionProvider algorithmCollectionProvider
) : IValidateOptions<JwtAuthenticationOptions>
{
    /// <summary>
    /// Gets the provider of the registered algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JwtAuthenticationOptions options)
    {
        var failures = new List<string>();
        var algorithms = AlgorithmCollectionProvider.Collection;

        AddPolicyFailures("JWT", name, options.ValidationParameters, algorithms, failures);

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Adds a failure for each part of the policy that the validation parameters of a scheme don't state: the
    /// signature algorithms, a token lifetime that requires an expiration time, the issuer and the audience; and a
    /// failure for each negative clock skew, negative maximum age or maximum lifetime of zero or less they carry, which
    /// the JWT validator would throw for on every token, and for each algorithm they name that isn't registered.
    /// </summary>
    /// <param name="schemeKind">The kind of the scheme that the failures name, such as <c>JWT</c>.</param>
    /// <param name="name">The name of the scheme that the failures name.</param>
    /// <param name="parameters">The validation parameters to check.</param>
    /// <param name="algorithms">The registered algorithms, which each algorithm the parameters name must be one
    /// of.</param>
    /// <param name="failures">The list that receives a failure for each part that the parameters don't state.</param>
    public static void AddPolicyFailures(
        string schemeKind,
        string? name,
        JwtValidationParameters parameters,
        IAlgorithmCollection algorithms,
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
        AddUnregisteredAlgorithmFailures(schemeKind, name, parameters, algorithms, failures);
    }

    /// <summary>
    /// Adds a failure for each algorithm that an algorithm list of the validation parameters of a scheme names and that
    /// the registered algorithms don't hold for that list's kind, since no token can use it.
    /// </summary>
    /// <param name="schemeKind">The kind of the scheme that the failures name, such as <c>JWT</c>.</param>
    /// <param name="name">The name of the scheme that the failures name.</param>
    /// <param name="parameters">The validation parameters to check.</param>
    /// <param name="algorithms">The registered algorithms.</param>
    /// <param name="failures">The list that receives a failure for each algorithm that isn't registered.</param>
    // See ADR-1671 decision 4.
    private static void AddUnregisteredAlgorithmFailures(
        string schemeKind,
        string? name,
        JwtValidationParameters parameters,
        IAlgorithmCollection algorithms,
        List<string> failures
    )
    {
        foreach (var algorithm in parameters.ValidSignatureAlgorithms ?? [])
        {
            if (algorithms.TryGetSignatureAlgorithm(algorithm, out _))
                continue;

            var failure = DescribeUnregisteredAlgorithm(
                schemeKind,
                name,
                algorithm,
                "signature",
                nameof(JwtValidationParameters.ValidSignatureAlgorithms)
            );
            failures.Add(failure);
        }

        foreach (var algorithm in parameters.ValidKeyManagementAlgorithms ?? [])
        {
            if (algorithms.TryGetKeyManagementAlgorithm(algorithm, out _))
                continue;

            var failure = DescribeUnregisteredAlgorithm(
                schemeKind,
                name,
                algorithm,
                "key management",
                nameof(JwtValidationParameters.ValidKeyManagementAlgorithms)
            );
            failures.Add(failure);
        }

        foreach (var algorithm in parameters.ValidContentEncryptionAlgorithms ?? [])
        {
            if (algorithms.TryGetAuthenticatedEncryptionAlgorithm(algorithm, out _))
                continue;

            var failure = DescribeUnregisteredAlgorithm(
                schemeKind,
                name,
                algorithm,
                "content encryption",
                nameof(JwtValidationParameters.ValidContentEncryptionAlgorithms)
            );
            failures.Add(failure);
        }

        foreach (var algorithm in parameters.ValidCompressionAlgorithms ?? [])
        {
            if (algorithms.TryGetCompressionAlgorithm(algorithm, out _))
                continue;

            var failure = DescribeUnregisteredAlgorithm(
                schemeKind,
                name,
                algorithm,
                "compression",
                nameof(JwtValidationParameters.ValidCompressionAlgorithms)
            );
            failures.Add(failure);
        }
    }

    /// <summary>
    /// Describes an algorithm that an algorithm list of the validation parameters of a scheme names and that isn't
    /// registered for that list's kind.
    /// </summary>
    /// <param name="schemeKind">The kind of the scheme that the failure names, such as <c>JWT</c>.</param>
    /// <param name="name">The name of the scheme that the failure names.</param>
    /// <param name="algorithm">The algorithm that isn't registered.</param>
    /// <param name="algorithmKind">The kind of the list, such as <c>signature</c>.</param>
    /// <param name="listName">The name of the list that names the algorithm.</param>
    /// <returns>The failure.</returns>
    private static string DescribeUnregisteredAlgorithm(
        string schemeKind,
        string? name,
        string algorithm,
        string algorithmKind,
        string listName
    ) =>
        $"The {schemeKind} authentication scheme '{name}' states the {algorithmKind} algorithm '{algorithm}', which is not registered: set ValidationParameters.{listName} to registered {algorithmKind} algorithms.";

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
