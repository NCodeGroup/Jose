# 1627. The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can replace

- **Status:** Accepted (amended by 1659)
- **Date:** 2026-12-12
- **Deciders:** NCode Group
- **Amends:** 1580

## Context

[ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md)
decision 5 leaves the replay, server-nonce and token-binding checks to the caller, and
`IDPoPProofService.TryValidateProof` is synchronous and holds no state
(`src/NCode.Jose.Abstractions/DPoP/IDPoPProofService.cs`, `NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12).

RFC 9449 §4.3 lists a server's checks of a proof, among them item 1, that there is not more than one `DPoP` header
field, which only the transport sees (ADR-1580 decision 6), item 10, the `nonce` when the server provided one, and
item 12, at a protected resource, the `ath` and that the token's bound key is the proof's; the checks "may be performed
in any order". RFC 9449 §11.1: a server can store the `jti` of each proof for the window in which the proof would be
accepted.

A cache or nonce that a host's instances share is reached over the network, so a check that reads one is asynchronous.

## Decision

**`IDPoPRequestValidator` makes every check RFC 9449 §4.3 asks of a server but the count of `DPoP` header fields, which
stays with the caller's transport: the stateless checks of `IDPoPProofService`, then the nonce, binding and replay
checks, the replay check last, over an `IDPoPNonceService` and an `IReplayCache` whose implementations hold the state
and which a host can replace.**

1. **The proof service.** `IDPoPProofService` keeps ADR-1580 decisions 1 to 4 and 6 and holds no state;
   `IDPoPRequestValidator` calls its `TryValidateProof` first.
2. **One request validator.** `IDPoPRequestValidator`, in `NCode.Jose.Abstractions`, namespace `NCode.Jose.DPoP`, has
   `ValueTask<DPoPRequestValidationResult> ValidateAsync(string proofJwt, DPoPRequestValidationParameters parameters,
   CancellationToken cancellationToken)`; `AddJoseLibrary` registers `DefaultDPoPRequestValidator` (`NCode.Jose`) with
   `TryAddSingleton`.
3. **Parameters.** `DPoPRequestValidationParameters` has `Proof`, the required `DPoPProofValidationParameters` of
   ADR-1580 decision 3; `RequireNonce`, `false` by default
   ([ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md));
   and `ExpectedJwkThumbprint`, the JWK thumbprint the request is bound to, or null
   ([ADR-1632](1632-a-dpop-bound-tokens-cnf-jkt-must-equal-the-proofs-jwk-thumbprint-compared-ordinally-and-an-unbound-token-is-refused-with-a-proof.md)).
4. **The order.** (1) `TryValidateProof`, refused with `invalid_dpop_proof`; (2) when `RequireNonce` is set, the nonce
   through `IDPoPNonceService` (ADR-1631), refused with `use_dpop_nonce`, or failed with `nonce_service_unavailable`
   when the service cannot answer (ADR-1630 decision 8); (3) the binding (ADR-1632), refused with
   `dpop_binding_mismatch`; (4) last, the replay check through `IReplayCache`
   ([ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md),
   [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md)),
   refused with `dpop_proof_replayed`, or failed with `replay_cache_unavailable` when the cache cannot answer
   ([ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md)).
   The first failure ends the validation, so a proof another check refuses takes no replay entry.
5. **The result.** `DPoPRequestValidationResult` has `IsValid`; `Proof`, the `DPoPProof` of a valid proof;
   `FailureCode`, `FailureReason` and `Exception`, the exception of a replay cache or nonce service that failed
   (ADR-1630); and `Nonce`, a nonce for the response's `DPoP-Nonce` header, or null (ADR-1631). A failure reason never
   holds the proof or the access token
   ([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)
   decision 6).
6. **The codes.** `DPoPValidationFailureCodes`, a static class of `const string` in `NCode.Jose.Abstractions`,
   namespace `NCode.Jose.DPoP`, an open vocabulary compared ordinally
   ([ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)):

   | Constant | Value | Reported when | Error a protected resource sends |
   | --- | --- | --- | --- |
   | `InvalidProof` | `invalid_dpop_proof` | a check of `IDPoPProofService` fails | `invalid_dpop_proof` |
   | `UseNonce` | `use_dpop_nonce` | `RequireNonce` is set and the nonce is missing or refused | `use_dpop_nonce` |
   | `BindingMismatch` | `dpop_binding_mismatch` | the proof's key is not the one the request is bound to, or an access token is bound to no key | `invalid_token` |
   | `ProofReplayed` | `dpop_proof_replayed` | the replay cache holds the proof's key | `invalid_dpop_proof` |
   | `ReplayCacheUnavailable` | `replay_cache_unavailable` | the replay cache cannot answer | none: 503 (ADR-1630) |
   | `NonceServiceUnavailable` | `nonce_service_unavailable` | the nonce service cannot answer | none: 503 (ADR-1630) |

   The last column follows RFC 9449 §7.1, which names `invalid_dpop_proof` for an invalid proof and answers a failed
   binding with `invalid_token` (Figure 16), and §9; the caller writes the answer, such as the `DPoP` scheme of
   `NCode.Jwt.AspNetCore` (#133).
7. **The state.** The replay cache (ADR-1628) and the nonce service (ADR-1631) hold it. `AddJoseLibrary` registers
   in-memory defaults with `TryAddSingleton`; a host's own singleton registration of `IReplayCache` or
   `IDPoPNonceService`, before or after `AddJoseLibrary`, takes the default's place, as a host of several instances does
   with implementations over a shared store.
8. **Amends.** This record amends ADR-1580 decision 5: the library makes the replay, nonce and binding checks through
   `IDPoPRequestValidator`; the caller still states its policy, answers a refusal with its protocol's error, and owns
   the state through the implementations it registers. ADR-1580's other decisions hold.

## Options considered

- **(a) The checks inside `IDPoPProofService`.** Rejected: `TryValidateProof` is synchronous, a shared cache is not, and
  a caller that needs only the stateless checks would take the cache and the nonce service.
- **(b) The checks left to each caller.** Rejected: every server repeats them, and the replay key, the entry's lifetime
  and the order drift.
- **(c) Three services the caller runs in turn.** Rejected: a caller that runs the replay check first lets a proof
  another check refuses take its cache entry.
- **(d) One request validator over replaceable state, the replay check last.** Chosen.

## Consequences

- A server validates a proof with one call and maps one code to its protocol's error.
- Smell: a replay entry added before another check, a cache or nonce call inside `IDPoPProofService`, or a caller that
  compares a `cnf.jkt` itself.

## References

- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) — open vocabularies
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) — the
  validation failure codes
- [ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md):
  DPoP proofs are created and validated by one JOSE service, and their stateful checks stay with the caller
  — DPoP proofs and their stateful checks, amended by this record
- [ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md):
  A replay cache adds a key with an expiry only if it is absent, in one atomic call, and its in-memory default is
  bounded
  — the replay cache
- [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md):
  A replay key is a hash of the issuer and jti, or of the key thumbprint and jti, kept until the token or proof is last
  accepted
  — replay keys and lifetimes
- [ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md):
  A replay cache that cannot answer fails the validation closed with the code replay_cache_unavailable, answered with
  503
  — a replay cache or nonce service that cannot answer
- [ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md):
  The DPoP server nonce is a random value a nonce service rotates, required only when the host asks, and refused with
  use_dpop_nonce
  — the DPoP server nonce
- [ADR-1632](1632-a-dpop-bound-tokens-cnf-jkt-must-equal-the-proofs-jwk-thumbprint-compared-ordinally-and-an-unbound-token-is-refused-with-a-proof.md):
  A DPoP-bound token's cnf.jkt must equal the proof's JWK thumbprint, compared ordinally, and an unbound token is
  refused with a proof
  — token binding
- RFC 9449 (DPoP) §4.3, §7.1, §9 and §11.1
- `src/NCode.Jose.Abstractions/DPoP/IDPoPProofService.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- [#129](https://github.com/NCodeGroup/Jose/issues/129) (this decision)
