// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Represents the outcome of validating one DPoP proof against the HTTP request it accompanies: the proof when every
/// check passes, or the code and reason of the first check that failed.
/// </summary>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1690 decision 8.
[PublicAPI]
public sealed class DPoPProofValidationResult
{
    /// <summary>
    /// Creates the result of a proof that passed every check.
    /// </summary>
    /// <param name="proof">The validated proof.</param>
    /// <returns>A valid result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proof"/> is <see langword="null"/>.</exception>
    public static DPoPProofValidationResult Success(DPoPProof proof)
    {
        ArgumentNullException.ThrowIfNull(proof);
        return new DPoPProofValidationResult { Proof = proof };
    }

    /// <summary>
    /// Creates the result of a proof that failed a check.
    /// </summary>
    /// <param name="failureCode">The code of the failure, one of <see cref="DPoPValidationFailureCodes"/>.</param>
    /// <param name="failureReason">The reason of the failure, suitable for an <c>error_description</c>.</param>
    /// <returns>An invalid result.</returns>
    /// <exception cref="ArgumentException"><paramref name="failureCode"/> or <paramref name="failureReason"/> is null
    /// or empty.</exception>
    public static DPoPProofValidationResult Fail(string failureCode, string failureReason)
    {
        ArgumentException.ThrowIfNullOrEmpty(failureCode);
        ArgumentException.ThrowIfNullOrEmpty(failureReason);
        return new DPoPProofValidationResult
        {
            FailureCode = failureCode,
            FailureReason = failureReason,
        };
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DPoPProofValidationResult"/> class.
    /// </summary>
    private DPoPProofValidationResult() { }

    /// <summary>
    /// Gets the validated proof, or <see langword="null"/> when a check failed.
    /// </summary>
    public DPoPProof? Proof { get; private init; }

    /// <summary>
    /// Gets the code of the failure, one of <see cref="DPoPValidationFailureCodes"/>, or <see langword="null"/> when
    /// the proof is valid.
    /// </summary>
    public string? FailureCode { get; private init; }

    /// <summary>
    /// Gets the reason of the failure, suitable for an <c>error_description</c>, or <see langword="null"/> when the
    /// proof is valid.
    /// </summary>
    public string? FailureReason { get; private init; }

    /// <summary>
    /// Gets a value indicating whether the proof passed every check. When <see langword="true"/>, <see cref="Proof"/>
    /// is not <see langword="null"/>; when <see langword="false"/>, <see cref="FailureCode"/> and
    /// <see cref="FailureReason"/> are not <see langword="null"/>.
    /// </summary>
    [MemberNotNullWhen(true, nameof(Proof))]
    [MemberNotNullWhen(false, nameof(FailureCode), nameof(FailureReason))]
    public bool IsValid => FailureCode is null;
}
