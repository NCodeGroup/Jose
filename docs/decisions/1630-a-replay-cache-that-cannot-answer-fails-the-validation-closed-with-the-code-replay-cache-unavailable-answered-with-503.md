# 1630. A replay cache that cannot answer fails the validation closed with the code replay_cache_unavailable, answered with 503

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group
- **Amends:** 1624

## Context

[project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md) decision 1
classes replay and nonce checks as correctness guards; decision 2 has such a guard fail closed when its store fails,
never read a failed read as absent, and answer `503 Service Unavailable` with a problem details body and a stable code
([project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md)), never `401`, `403` or
`404`; decision 4 makes its store a readiness dependency.

[ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) sets a
failure's code where it is detected. `DefaultJwtValidator` turns an exception a handler throws into a failed result
(`src/NCode.Jwt/Validation/DefaultJwtValidator.cs`, `NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12), whose
`FailureCode` is the exception's when it is a `JwtValidationException`
(`src/NCode.Jwt.Abstractions/Validation/JwtValidationResult.cs`, `NCodeGroup/Jose` branch `main` at cf092a2, read
2026-12-12).

[ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)
decision 2 answers a failed token with 401 `invalid_token` whatever its `FailureCode`, and decision 4 answers with 503
only a failure a `DiscoveryException` causes.

## Decision

**A replay cache that throws fails the validation closed with the code `replay_cache_unavailable`, in the JWT validator
and the DPoP request validator alike, and an HTTP host answers it with 503 and that code, never 401. A nonce service
that throws fails the DPoP request validator closed the same way, with the code `nonce_service_unavailable`.**

1. **Closed.** An exception from `IReplayCache.TryAddAsync`, the `InvalidOperationException` of a full
   `MemoryReplayCache`
   ([ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md)
   decision 5) among them, is never read as an absent or a held key: the validation fails.
2. **A JWT.** `TokenReplayRequirementHandler`
   ([ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md))
   throws a `JwtValidationException` whose `FailureCode` is `replay_cache_unavailable`, the value of the constant
   `JwtValidationFailureCodes.ReplayCacheUnavailable`, and whose inner exception is the cache's, so the result carries
   the code and the cause; it never reports `token_replayed` for a key it could not check.
3. **A DPoP proof.** `IDPoPRequestValidator` returns a failed result whose `FailureCode` is
   `DPoPValidationFailureCodes.ReplayCacheUnavailable`, `replay_cache_unavailable`, with the cache's exception as its
   `Exception`
   ([ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)).
4. **One value.** Both constants are `replay_cache_unavailable`, so a host maps one code for both validators
   (ADR-1564).
5. **Cancellation.** An `OperationCanceledException` for the caller's own `CancellationToken` is not a cache failure:
   neither validator reports it as `replay_cache_unavailable` or `nonce_service_unavailable`. The handler lets it escape
   unchanged, `DefaultJwtValidator` reports it as it reports any exception a handler throws, a failed result with the
   code `invalid_token`, and `DefaultDPoPRequestValidator` lets it propagate.
6. **The HTTP answer.** 503 with an `application/problem+json` body whose `code` is the failure's code, never 401 or 403
   (project-template ADR-0144 decision 2). In `NCode.Jwt.AspNetCore`, the Bearer scheme answers a failure whose
   `FailureCode` is `replay_cache_unavailable`, and the `DPoP` scheme that one and `nonce_service_unavailable`, as
   ADR-1624 decision 4 answers an outage of the key source: 503, no `WWW-Authenticate`, and a body of `title`
   `Service Unavailable`, `status` 503 and `code`. #133 adds this answer to both schemes.
7. **Readiness.** A host's shared store is its readiness dependency (project-template ADR-0144 decision 4); the library
   adds no health check.
8. **A nonce service.** The nonce checks are correctness guards too (project-template ADR-0144 decision 1), and an
   `IDPoPNonceService` a host registers over shared state
   ([ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md)
   decision 7) is a store. An exception from it is never read as a missing, refused or accepted nonce:
   `IDPoPRequestValidator` returns a failed result whose `FailureCode` is
   `DPoPValidationFailureCodes.NonceServiceUnavailable`, `nonce_service_unavailable`, with the service's exception as
   its `Exception`, and decision 6 answers it as it answers `replay_cache_unavailable`. The default nonce service keeps
   its state in memory and has no store to fail.
9. **Amends.** This record amends ADR-1624 decisions 2 and 4: a replay cache or nonce service outage is answered as an
   outage of the key source is, not as a failed token.

## Options considered

- **(a) Failing open.** Rejected: a replayed credential is accepted for as long as the outage lasts (project-template
  ADR-0144).
- **(b) The failure reported as `token_replayed` or `invalid_token`.** Rejected: an outage reads as the client's fault,
  and a client discards a valid token.
- **(c) 401, as ADR-1624 decision 2 answers every failed token.** Rejected: an outage signs nobody out
  (project-template ADR-0144 decision 2).
- **(d) Closed with a code of its own and answered with 503.** Chosen.

## Consequences

- An outage of the cache or the nonce service fails, visibly, every validation that needs it.
- Smell: a cache exception caught as a miss, `token_replayed` for an unanswered key, or a cache outage answered with
  401.

## References

- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) —
  machine-readable failure codes
- [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md):
  A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503
  — the failed bearer token and the key source outage (amended)
- [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md):
  The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can
  replace
  — the DPoP request validator
- [ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md):
  A replay cache adds a key with an expiry only if it is absent, in one atomic call, and its in-memory default is
  bounded
  — the replay cache
- [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md):
  A replay key is a hash of the issuer and jti, or of the key thumbprint and jti, kept until the token or proof is last
  accepted
  — replay keys and lifetimes
- [ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md):
  The DPoP server nonce is a random value a nonce service rotates, required only when the host asks, and refused with
  use_dpop_nonce
  — the DPoP server nonce
- [project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) — a failure carries a
  machine-readable code
- [project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md) —
  correctness guards fail closed
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- `src/NCode.Jwt.Abstractions/Validation/JwtValidationResult.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read
  2026-12-12)
- [#129](https://github.com/NCodeGroup/Jose/issues/129) (this decision)
