# 1632. A DPoP-bound token's cnf.jkt must equal the proof's JWK thumbprint, compared ordinally, and an unbound token is refused with a proof

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 9449 §6: a resource server MUST ensure that the proof's public key is the one bound to the access token. §6.1: a
JWT access token carries the binding as the `jkt` member of its `cnf` claim (RFC 7800 §3.1), the base64url of the
RFC 7638 JWK SHA-256 thumbprint; §6.2: an introspection response carries the same `cnf` as a top-level member. §7: the
proof's `ath` binds the token's value. §7.1: Figure 16 answers a failed binding with `error="invalid_token"`. §7.2: a
resource server MUST reject a DPoP-bound access token received as a bearer token. §10: the authorization request
parameter `dpop_jkt` carries the same thumbprint, which the authorization server compares with the proof's key.

`DPoPProof.JwkThumbprint` is the base64url SHA-256 thumbprint of RFC 7638
(`src/NCode.Jose.Abstractions/DPoP/DPoPProof.cs`), and `DefaultDPoPProofService` compares `ath` ordinally
(`src/NCode.Jose/DPoP/DefaultDPoPProofService.cs`), both in `NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12.
[Project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
decision 3 compares a secret, a MAC, a hash or a verifier in constant time.
[ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
has the Bearer scheme of `NCode.Jwt.AspNetCore` validate through `IJwtValidator`.

## Decision

**A request is bound to a key by the thumbprint its caller passes as `ExpectedJwkThumbprint`, an access token's
`cnf.jkt` or an authorization request's `dpop_jkt`; `IDPoPRequestValidator` compares it ordinally with the proof's
`JwkThumbprint`, and refuses a proof that accompanies an access token bound to no key.**

1. **What is compared.** `DPoPRequestValidationParameters.ExpectedJwkThumbprint` with `DPoPProof.JwkThumbprint`, both
   the base64url without padding of the RFC 7638 SHA-256 thumbprint, as exact strings with an ordinal comparison,
   without decoding or case folding.
2. **Not in constant time.** Both values are the thumbprint of a public key, which the proof carries in its `jwk`
   header and a token or an authorization request names in the clear, so neither is a secret or a derivative of one,
   such as the MAC, the hash or the verifier that project-template ADR-0146 decision 3 compares in constant time.
3. **Where the thumbprint comes from.** The caller reads it, from a validated JWT's payload as the `jkt` string member
   of its `cnf` object, from an introspection response as its top-level `cnf.jkt` (RFC 9449 §6.2), or at a token
   endpoint from the authorization request's `dpop_jkt` (§10). A `cnf` that is not an object, or a `jkt` that is not a
   string, binds nothing, and the caller passes null.
4. **When.** When the proof's `DPoPProofValidationParameters.AccessToken` is set, the request must be bound, and a null
   or different `ExpectedJwkThumbprint` fails with `dpop_binding_mismatch`; when no access token is set but
   `ExpectedJwkThumbprint` is, it must equal the proof's; when neither is set, nothing is compared.
5. **`ath` stays where it is.** `IDPoPProofService` checks `ath` against the access token
   ([ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md)
   decision 4), and the binding adds the key, so the token, the key and the proof are bound together (RFC 9449 §7).
6. **The answer.** A protected resource answers `dpop_binding_mismatch` with `error="invalid_token"` (RFC 9449 §7.1), as
   [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)
   decision 6 maps it.
7. **A bound token as a bearer.** The Bearer scheme of `NCode.Jwt.AspNetCore` (ADR-1622) refuses a token whose payload
   holds a `cnf.jkt` with `invalid_token` (RFC 9449 §7.2); #133 adds this refusal.

## Options considered

- **(a) The binding as a JWT requirement of `IJwtValidator`.** Rejected: an introspected token and a `dpop_jkt` have no
  JWT payload to judge.
- **(b) Decoding both thumbprints and comparing bytes.** Rejected: both sides are the one base64url form RFC 9449 §6.1
  names, so another spelling is another value.
- **(c) An unbound token accepted with a proof.** Rejected: RFC 9449 §6 asks that the token's key be the proof's, and an
  unbound token names no key.
- **(d) An ordinal comparison of the thumbprint the caller passes.** Chosen.

## Consequences

- One comparison serves a JWT, an introspected token and a `dpop_jkt`.
- Smell: a thumbprint compared after decoding or case folding, a proof accepted with an unbound access token, or a bound
  token accepted as a bearer.

## References

- [ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md):
  DPoP proofs are created and validated by one JOSE service, and their stateful checks stay with the caller
  — DPoP proofs and their stateful checks
- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the
  Authorization header
  — the Bearer scheme
- [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md):
  The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can
  replace
  — the DPoP request validator
- [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  — secrets
- RFC 7638 (JWK Thumbprint)
- RFC 7800 (Proof-of-Possession Key Semantics for JWTs) §3.1
- RFC 9449 (DPoP) §6, §6.1, §6.2, §7, §7.1, §7.2, §10
- `src/NCode.Jose.Abstractions/DPoP/DPoPProof.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- [#129](https://github.com/NCodeGroup/Jose/issues/129) (this decision)
