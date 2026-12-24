# 1631. The DPoP server nonce is a random value a nonce service rotates, required only when the host asks, and refused with use_dpop_nonce

- **Status:** Accepted (amended by 1716)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 9449 §8: a server MAY supply a nonce, which MUST be unpredictable. It answers a request without one, or with a
mismatched one, with the error `use_dpop_nonce` and the nonce to use in a `DPoP-Nonce` header, of which there MUST NOT
be more than one; it MUST refuse a `nonce` claim that does not exactly match a nonce it recently supplied. A client
keeps one nonce and a server a window of recent ones. §8.1: `nonce = 1*NQCHAR` (RFC 6749 Appendix A). §8.2: a server MAY
supply a fresh nonce in a 200 response, and a response that carries one should be uncacheable, such as with
`Cache-Control: no-store`.

RFC 9449 §9: a resource server answers 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` and a `DPoP-Nonce`
header. §11.1: one nonce may be used and accepted many times while `jti` values are tracked, and a server may put its
own time in a nonce. §11.2: unpredictable nonces stop pre-generated proofs. §11.3: a server MUST NOT accept a proof
without a `nonce` once it has provided one to the client.

The product checks an options class at start with a hand-written `IValidateOptions<T>` registered with
`ValidateOnStart()`, such as `JoseSerializerOptionsValidator` (`src/NCode.Jose/JoseSerializerOptionsValidator.cs`,
`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12;
[project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)).

## Decision

**`IDPoPNonceService` issues, rotates and checks DPoP server nonces, and its default keeps a random current nonce and
the one before it in memory; `IDPoPRequestValidator` asks for a nonce only when the host sets `RequireNonce`, and
refuses a missing or unknown one with `use_dpop_nonce` and the nonce to send.**

1. **The service.** `IDPoPNonceService`, in `NCode.Jose.Abstractions`, namespace `NCode.Jose.DPoP`, has
   `ValueTask<string> IssueNonceAsync(CancellationToken cancellationToken)`, the nonce a server sends, and
   `ValueTask<DPoPNonceValidationResult> ValidateNonceAsync(string? nonce, CancellationToken cancellationToken)`, whose
   result has `IsValid` and `NextNonce`, the nonce to send in the response, or null.
2. **Only when required.** `IDPoPRequestValidator` calls the service only when
   `DPoPRequestValidationParameters.RequireNonce` is `true`
   ([ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md));
   every proof then needs an accepted nonce, which meets RFC 9449 §11.3 without state per client. While it is `false`, a
   proof's `nonce` claim is not checked.
3. **The default.** `MemoryDPoPNonceService` (`NCode.Jose`), which `AddJoseLibrary` registers with `TryAddSingleton`,
   keeps a current and a previous nonce in memory, each 16 bytes from `RandomNumberGenerator` written in base64url
   without padding: 22 characters, all NQCHAR, and unpredictable. It is named for how it works, as the first carve-out
   of [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md) says, since
   a host's own service over shared state is another variant. A nonce is a challenge that any caller receives, not a
   credential the application issues, so project-template ADR-0146 decision 4's 256 bits do not apply.
4. **Rotation.** When the current nonce is older than `DPoPNonceOptions.RotationPeriod` by the registered
   `TimeProvider`, the next call makes a fresh current nonce and keeps the replaced one as the previous. A nonce is
   accepted when it equals the current one, or the previous one while that is younger than twice the period, compared
   ordinally, as RFC 9449 §8's exact match asks, and not in constant time: a caller that sends no nonce receives the
   current one (decision 5), so it is no secret (project-template ADR-0146 decision 3). `DPoPNonceOptions`
   (`NCode.Jose.Abstractions`, namespace `NCode.Jose.DPoP`) sets `RotationPeriod`, 5 minutes by default, more than zero
   and at most 1 hour, checked at start by a hand-written `IValidateOptions<DPoPNonceOptions>` registered with
   `ValidateOnStart()`.
5. **The next nonce.** A missing or refused nonce gets the current nonce as `NextNonce`, and so does an accepted
   previous nonce, so a client moves on without a refusal (RFC 9449 §8.2); an accepted current nonce gets null.
   `IDPoPRequestValidator` returns it as the result's `Nonce`.
6. **The answer.** A refused nonce fails with `use_dpop_nonce` (ADR-1627). An authorization server answers 400 with the
   error `use_dpop_nonce` (RFC 9449 §8), a resource server 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"`
   (§9); either sends the nonce in one `DPoP-Nonce` header, and a response that carries a `DPoP-Nonce` header also
   carries `Cache-Control: no-store` (§8.2). The `DPoP` scheme of `NCode.Jwt.AspNetCore` (#133) writes this.
7. **Several instances.** The default serves one process; a host of several instances registers an
   `IDPoPNonceService` over shared state (ADR-1627 decision 7), or a client may be refused once at each. A service that
   cannot answer fails the validation closed with `nonce_service_unavailable`, answered with 503
   ([ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md)
   decision 8).

## Options considered

- **(a) A nonce that carries the server's time under a MAC, as RFC 9449 §11.1 allows.** Rejected: every instance must
  share and rotate the MAC key, which is the same shared state, and a key made per process gives no more than a random
  value does.
- **(b) A nonce per client, stored by key thumbprint.** Rejected: memory grows with clients, and an unauthenticated
  proof makes the server store one.
- **(c) A nonce always required.** Rejected: every client pays a round trip, and RFC 9449 §8 leaves the choice to the
  server.
- **(d) A nonce good for one use.** Rejected: RFC 9449 §11.1 accepts reuse while `jti` values are tracked, and one use
  costs a round trip per request.
- **(e) A rotating random nonce, required when the host asks.** Chosen.

## Consequences

- A host turns nonces on with one parameter.
- Smell: a nonce accepted without an exact match, more than one `DPoP-Nonce` header, or a `DPoP-Nonce` response without
  `Cache-Control: no-store`.

## References

- [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md):
  The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can
  replace
  — the DPoP request validator
- [ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md):
  A replay cache that cannot answer fails the validation closed with the code replay_cache_unavailable, answered with
  503
  — a replay cache or nonce service that cannot answer
- [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md) — the name of
  a canonical implementation and its carve-outs
- [project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md) —
  configuration validated at startup
- [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  — secrets
- RFC 6749 (OAuth 2.0) Appendix A
- RFC 9449 (DPoP) §8, §8.1, §8.2, §9, §11.1, §11.2, §11.3
- `src/NCode.Jose/JoseSerializerOptionsValidator.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- [#129](https://github.com/NCodeGroup/Jose/issues/129) (this decision)
