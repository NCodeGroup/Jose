// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Jose.Algorithms;

namespace NCode.Jwt.AspNetCore.Authentication;

/// <summary>
/// Refuses the options of a DPoP authentication scheme whose validation parameters, proof algorithms or proof
/// lifetime state too little or too much, or whose proof algorithms name one that no proof can be signed with.
/// </summary>
/// <param name="algorithmCollectionProvider">The provider of the registered algorithms, which each proof algorithm must
/// name an asymmetric signature algorithm of.</param>
// See ADR-1626 decision 5, ADR-1640 decision 2 and ADR-1661 decision 3.
internal class DPoPAuthenticationOptionsValidator(
    IAlgorithmCollectionProvider algorithmCollectionProvider
) : IValidateOptions<DPoPAuthenticationOptions>
{
    /// <summary>
    /// The longest lifetime of a proof that a scheme accepts.
    /// </summary>
    private static TimeSpan MaxProofLifetime { get; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Lists the codes of the registered signature algorithms that accept only asymmetric keys, the ones a proof can be
    /// signed with, as <see cref="JwtAuthenticationOptionsValidator.FormatAlgorithmCodes"/> lists algorithm names.
    /// </summary>
    /// <param name="algorithms">The registered algorithms.</param>
    /// <returns>The list, which is <c>[]</c> when no such algorithm is registered.</returns>
    // See ADR-1661 decision 3.
    private static string ListAsymmetricSignatureAlgorithms(IAlgorithmCollection algorithms)
    {
        var codes = new List<string>();
        foreach (var algorithm in algorithms)
        {
            if (
                algorithm.Type == AlgorithmType.DigitalSignature
                && algorithms.TryGetAsymmetricSignatureAlgorithm(algorithm.Name, out _)
            )
                codes.Add(algorithm.Name);
        }

        return JwtAuthenticationOptionsValidator.FormatAlgorithmCodes(codes);
    }

    /// <summary>
    /// Gets the provider of the registered algorithms.
    /// </summary>
    private IAlgorithmCollectionProvider AlgorithmCollectionProvider { get; } =
        algorithmCollectionProvider;

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, DPoPAuthenticationOptions options)
    {
        var failures = new List<string>();
        var algorithms = AlgorithmCollectionProvider.Collection;

        JwtAuthenticationOptionsValidator.AddPolicyFailures(
            "DPoP",
            name,
            options.ValidationParameters,
            algorithms,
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
        else
        {
            AddUnsupportedAlgorithmFailures(name, proofAlgorithms, failures);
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
    /// Adds a failure for each proof algorithm that is not a registered signature algorithm that accepts only
    /// asymmetric keys, since the proof service refuses every proof signed with it, listing the ones that are.
    /// </summary>
    /// <param name="name">The name of the scheme that the failures name.</param>
    /// <param name="proofAlgorithms">The proof algorithms, each fit for a quoted <c>algs</c> parameter.</param>
    /// <param name="failures">The list that receives a failure for each algorithm that no proof can be signed
    /// with.</param>
    private void AddUnsupportedAlgorithmFailures(
        string? name,
        IReadOnlyCollection<string> proofAlgorithms,
        List<string> failures
    )
    {
        var algorithms = AlgorithmCollectionProvider.Collection;
        string? accepted = null;
        foreach (var algorithm in proofAlgorithms)
        {
            if (algorithms.TryGetAsymmetricSignatureAlgorithm(algorithm, out _))
                continue;

            accepted ??= ListAsymmetricSignatureAlgorithms(algorithms);
            failures.Add(
                $"The DPoP authentication scheme '{name}' states the proof algorithm '{algorithm}', which is not a registered asymmetric signature algorithm: set ProofAlgorithms to registered asymmetric signature algorithms, which are {accepted}."
            );
        }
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
