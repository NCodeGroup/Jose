// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;

namespace NCode.Jwt.AspNetCore.Authentication;

// See ADR-1626 decision 5 and ADR-1640 decision 2.
/// <summary>
/// Refuses the options of a DPoP authentication scheme whose validation parameters, proof algorithms or proof
/// lifetime state too little or too much.
/// </summary>
internal class DPoPAuthenticationOptionsValidator : IValidateOptions<DPoPAuthenticationOptions>
{
    /// <summary>
    /// The longest lifetime of a proof that a scheme accepts.
    /// </summary>
    private static TimeSpan MaxProofLifetime { get; } = TimeSpan.FromHours(1);

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, DPoPAuthenticationOptions options)
    {
        var failures = new List<string>();

        JwtAuthenticationOptionsValidator.AddPolicyFailures(
            "DPoP",
            name,
            options.ValidationParameters,
            failures
        );

        var proofAlgorithms = options.ProofAlgorithms;
        if (proofAlgorithms is not { Count: > 0 })
        {
            failures.Add(
                $"The DPoP authentication scheme '{name}' states no proof algorithms: set ProofAlgorithms."
            );
        }
        else if (!AreAlgorithmNames(proofAlgorithms))
        {
            failures.Add(
                $"The DPoP authentication scheme '{name}' states a proof algorithm that is empty or holds a space, a control character, a quotation mark or a backslash: set ProofAlgorithms to JWS alg values."
            );
        }

        var lifetime = options.ProofLifetime;
        if (lifetime <= TimeSpan.Zero || lifetime > MaxProofLifetime)
        {
            failures.Add(
                $"The DPoP authentication scheme '{name}' states a ProofLifetime of {lifetime}: set it to more than zero and at most 1 hour."
            );
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Determines whether each name is fit for a quoted <c>algs</c> parameter: not empty, and made of visible ASCII
    /// characters other than a quotation mark and a backslash.
    /// </summary>
    /// <param name="names">The proof algorithm names to check.</param>
    /// <returns><see langword="true"/> when every name is fit.</returns>
    private static bool AreAlgorithmNames(IReadOnlyCollection<string> names)
    {
        foreach (var name in names)
        {
            if (string.IsNullOrEmpty(name))
                return false;

            foreach (var character in name)
            {
                if (character <= ' ' || character > '~' || character == '"' || character == '\\')
                    return false;
            }
        }

        return true;
    }
}
