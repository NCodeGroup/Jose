// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Validates the DPoP proof of a request with four checks in order: the proof's own checks, the server's nonce, the key
/// the request is bound to, and replay.
/// </summary>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1627.
[PublicAPI]
public interface IDPoPRequestValidator
{
    /// <summary>
    /// Validates the DPoP proof of one request. The first failing check ends the validation, so a refused proof is
    /// never recorded as used.
    /// </summary>
    /// <param name="proofJwt">The compact proof from the <c>DPoP</c> request header.</param>
    /// <param name="parameters">The request, the policy and the expectations the proof is validated against.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The validated proof, or the code and reason of the first check that failed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofJwt"/> or <paramref name="parameters"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The <see cref="DPoPProofValidationParameters.Lifetime"/> of the
    /// <see cref="DPoPRequestValidationParameters.Proof"/> of <paramref name="parameters"/> is negative.</exception>
    /// <exception cref="OperationCanceledException">The <paramref name="cancellationToken"/> was cancelled.</exception>
    ValueTask<DPoPRequestValidationResult> ValidateAsync(
        string proofJwt,
        DPoPRequestValidationParameters parameters,
        CancellationToken cancellationToken
    );
}
