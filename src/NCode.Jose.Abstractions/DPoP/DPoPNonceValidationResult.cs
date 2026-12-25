// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Represents the answer of an <see cref="IDPoPNonceService"/> to a proof's <c>nonce</c> claim.
/// </summary>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1631 decision 5.
[PublicAPI]
public sealed class DPoPNonceValidationResult
{
    /// <summary>
    /// Creates the result of an accepted nonce.
    /// </summary>
    /// <param name="nextNonce">The nonce to send in the response, or <see langword="null"/> when the client holds the
    /// current one.</param>
    /// <returns>A valid result.</returns>
    public static DPoPNonceValidationResult Success(string? nextNonce)
    {
        return new DPoPNonceValidationResult(true, nextNonce);
    }

    /// <summary>
    /// Creates the result of a missing or refused nonce.
    /// </summary>
    /// <param name="nextNonce">The nonce the client must send.</param>
    /// <returns>An invalid result.</returns>
    /// <exception cref="ArgumentException"><paramref name="nextNonce"/> is null or empty.</exception>
    public static DPoPNonceValidationResult Fail(string nextNonce)
    {
        ArgumentException.ThrowIfNullOrEmpty(nextNonce);
        return new DPoPNonceValidationResult(false, nextNonce);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DPoPNonceValidationResult"/> class.
    /// </summary>
    /// <param name="isValid">Whether the nonce is accepted.</param>
    /// <param name="nextNonce">The nonce to send in the response, if any.</param>
    private DPoPNonceValidationResult(bool isValid, string? nextNonce)
    {
        IsValid = isValid;
        NextNonce = nextNonce;
    }

    /// <summary>
    /// Gets a value indicating whether the nonce is accepted. When <see langword="false"/>, <see cref="NextNonce"/> is
    /// not <see langword="null"/>.
    /// </summary>
    [MemberNotNullWhen(false, nameof(NextNonce))]
    public bool IsValid { get; }

    /// <summary>
    /// Gets the nonce to send in the response, or <see langword="null"/> when the client holds the current one.
    /// </summary>
    public string? NextNonce { get; }
}
