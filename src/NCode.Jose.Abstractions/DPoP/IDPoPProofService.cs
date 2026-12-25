// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// Creates and validates DPoP proofs (RFC 9449): compact <c>dpop+jwt</c> JWS tokens signed by an asymmetric key whose
/// public half travels in the proof's own <c>jwk</c> header. Validation covers everything a single proof can prove on
/// its own — structure, signature, HTTP binding, freshness, and access-token hash — and returns the proof's JWK
/// thumbprint (<c>jkt</c>), <c>jti</c>, and <c>nonce</c>. <see cref="IDPoPRequestValidator"/> adds the checks that
/// need state: the server's nonce, the key the request is bound to, and replay.
/// </summary>
/// <seealso href="/guides/sign-and-verify-a-jws/"/>
[PublicAPI]
public interface IDPoPProofService
{
    /// <summary>
    /// Creates a DPoP proof for one HTTP request.
    /// </summary>
    /// <param name="parameters">The signing credentials and the request the proof is bound to.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The compact <c>dpop+jwt</c> proof.</returns>
    /// <exception cref="ArgumentException">The signing key is not an asymmetric key, its public key cannot be exported
    /// as a JSON Web Key, or the HTTP URI is not an absolute HTTP or HTTPS URI.</exception>
    // See ADR-1565.
    ValueTask<string> CreateProofAsync(
        DPoPProofCreationParameters parameters,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Validates a DPoP proof against the HTTP request it accompanies.
    /// </summary>
    /// <param name="proofJwt">The compact proof from the <c>DPoP</c> request header.</param>
    /// <param name="parameters">The request and policy the proof is validated against.</param>
    /// <returns>The validated proof, or the code and reason of the first check that failed; a proof that fails a check
    /// fails with <see cref="DPoPValidationFailureCodes.InvalidProof"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofJwt"/> or <paramref name="parameters"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The <see cref="DPoPProofValidationParameters.Lifetime"/> of
    /// <paramref name="parameters"/> is negative.</exception>
    DPoPProofValidationResult ValidateProof(
        string proofJwt,
        DPoPProofValidationParameters parameters
    );
}
