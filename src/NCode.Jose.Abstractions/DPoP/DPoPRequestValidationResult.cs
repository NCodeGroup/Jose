// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Represents the outcome of validating the DPoP proof of a request: the proof when every check passes, or the code
/// and reason of the first check that failed.
/// </summary>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1627 decisions 5 and 6.
[PublicAPI]
public sealed class DPoPRequestValidationResult
{
    /// <summary>
    /// Creates the result of a request whose proof passed every check.
    /// </summary>
    /// <param name="proof">The validated proof.</param>
    /// <param name="nonce">The nonce to send in the response, or <see langword="null"/> when the client holds the
    /// current one.</param>
    /// <returns>A valid result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proof"/> is <see langword="null"/>.</exception>
    public static DPoPRequestValidationResult Success(DPoPProof proof, string? nonce)
    {
        ArgumentNullException.ThrowIfNull(proof);
        return new DPoPRequestValidationResult { Proof = proof, Nonce = nonce };
    }

    /// <summary>
    /// Creates the result of a request whose proof failed a check.
    /// </summary>
    /// <param name="failureCode">The code of the failure, one of <see cref="DPoPValidationFailureCodes"/>.</param>
    /// <param name="failureReason">The reason of the failure. It never holds the proof or the access token.</param>
    /// <param name="nonce">The nonce to send in the response, or <see langword="null"/> when there is none.</param>
    /// <returns>An invalid result.</returns>
    /// <exception cref="ArgumentException"><paramref name="failureCode"/> or <paramref name="failureReason"/> is null
    /// or empty.</exception>
    public static DPoPRequestValidationResult Fail(
        string failureCode,
        string failureReason,
        string? nonce
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(failureCode);
        ArgumentException.ThrowIfNullOrEmpty(failureReason);
        return new DPoPRequestValidationResult
        {
            FailureCode = failureCode,
            FailureReason = failureReason,
            Nonce = nonce,
        };
    }

    /// <summary>
    /// Creates the result of a request whose validation failed because the replay cache or the nonce service could not
    /// answer.
    /// </summary>
    /// <param name="failureCode">The code of the failure, one of <see cref="DPoPValidationFailureCodes"/>.</param>
    /// <param name="failureReason">The reason of the failure. It never holds the proof or the access token.</param>
    /// <param name="nonce">The nonce to send in the response, or <see langword="null"/> when there is none.</param>
    /// <param name="exception">The exception the replay cache or the nonce service threw.</param>
    /// <returns>An invalid result.</returns>
    /// <exception cref="ArgumentException"><paramref name="failureCode"/> or <paramref name="failureReason"/> is null
    /// or empty.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="exception"/> is <see langword="null"/>.</exception>
    public static DPoPRequestValidationResult Fail(
        string failureCode,
        string failureReason,
        string? nonce,
        Exception exception
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(failureCode);
        ArgumentException.ThrowIfNullOrEmpty(failureReason);
        ArgumentNullException.ThrowIfNull(exception);
        return new DPoPRequestValidationResult
        {
            FailureCode = failureCode,
            FailureReason = failureReason,
            Nonce = nonce,
            Exception = exception,
        };
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DPoPRequestValidationResult"/> class.
    /// </summary>
    private DPoPRequestValidationResult() { }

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
    /// Gets the reason of the failure, or <see langword="null"/> when the proof is valid. It never holds the proof or
    /// the access token.
    /// </summary>
    public string? FailureReason { get; private init; }

    /// <summary>
    /// Gets the exception the replay cache or the nonce service threw, or <see langword="null"/> when the failure has
    /// no exception.
    /// </summary>
    public Exception? Exception { get; private init; }

    /// <summary>
    /// Gets the nonce to send in the response, or <see langword="null"/> when there is none.
    /// </summary>
    public string? Nonce { get; private init; }

    /// <summary>
    /// Gets a value indicating whether the proof passed every check. When <see langword="true"/>, <see cref="Proof"/>
    /// is not <see langword="null"/>; when <see langword="false"/>, <see cref="FailureCode"/> and
    /// <see cref="FailureReason"/> are not <see langword="null"/>.
    /// </summary>
    [MemberNotNullWhen(true, nameof(Proof))]
    [MemberNotNullWhen(false, nameof(FailureCode), nameof(FailureReason))]
    public bool IsValid => FailureCode is null;
}
