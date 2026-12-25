// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Jose.DPoP;

/// <summary>
/// The known codes of a DPoP request validation failure. Carried on
/// <see cref="DPoPRequestValidationResult.FailureCode"/> so a caller can tell why a request failed without matching on
/// the text of the failure reason.
/// </summary>
/// <remarks>
/// The codes are an open vocabulary: a host that validates a request for its own cause may pass a code of its own.
/// Codes are compared ordinally.
/// </remarks>
/// <seealso href="/guides/validate-dpop-proofs/"/>
// See ADR-1627 decisions 5 and 6.
[PublicAPI]
public static class DPoPValidationFailureCodes
{
    /// <summary>
    /// A check of the proof service fails: the proof is malformed, badly signed, or does not match the request. The
    /// answer is <c>invalid_dpop_proof</c>.
    /// </summary>
    public const string InvalidProof = "invalid_dpop_proof";

    /// <summary>
    /// The host requires a nonce and the proof's <c>nonce</c> is missing or refused. The answer is
    /// <c>use_dpop_nonce</c>, with the nonce to send.
    /// </summary>
    public const string UseNonce = "use_dpop_nonce";

    /// <summary>
    /// The proof's key is not the one the request is bound to, or an access token is bound to no key. The answer is
    /// <c>invalid_token</c>.
    /// </summary>
    public const string BindingMismatch = "dpop_binding_mismatch";

    /// <summary>
    /// The replay cache holds the proof's key, so the proof was used before. The answer is <c>invalid_dpop_proof</c>.
    /// </summary>
    public const string ProofReplayed = "dpop_proof_replayed";

    /// <summary>
    /// The replay cache cannot answer, so the validation fails closed. There is no protocol answer; the response is
    /// 503.
    /// </summary>
    public const string ReplayCacheUnavailable = "replay_cache_unavailable";

    /// <summary>
    /// The nonce service cannot answer, so the validation fails closed. There is no protocol answer; the response is
    /// 503.
    /// </summary>
    public const string NonceServiceUnavailable = "nonce_service_unavailable";
}
