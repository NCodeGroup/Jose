# 1640. The DPoP scheme validates the token, then its proof, and answers each failure code as RFC 9449 names it

- **Status:** Accepted (amended by 1661)
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

RFC 9449 §7.1 sends a DPoP-bound token as `Authorization: DPoP <token68>` with its proof in the `DPoP` header; a
resource server MUST check that a proof was received, check it as §4.3 says, whose item 1 allows not more than one
`DPoP` header, and check that its key is the token's. The challenge SHOULD carry an `error`, `invalid_dpop_proof`
for an invalid proof, and `algs`, the JWS algorithms accepted for a proof. §7.2: a resource server MUST reject a
DPoP-bound token received as a bearer token.

[ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md) puts the `DPoP` scheme in `NCode.Jwt.AspNetCore`;
[ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md) decision 6 names the error each failure code of `IDPoPRequestValidator` is answered with;
[ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md) decision 6 answers a replay cache or nonce service outage with 503;
[ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md) decision 6 sends a nonce in one `DPoP-Nonce` header with `Cache-Control: no-store`; and
[ADR-1632](1632-a-dpop-bound-tokens-cnf-jkt-must-equal-the-proofs-jwk-thumbprint-compared-ordinally-and-an-unbound-token-is-refused-with-a-proof.md) decision 3 reads a token's `cnf.jkt`. No record names the scheme's options, headers, order,
`htu` or events.

## Decision

**`AddDPoPAuthentication` registers the scheme `DPoP`, which validates the token of one `Authorization: DPoP`
header with `IJwtValidator`, then the proof of one `DPoP` header with `IDPoPRequestValidator` against the request
and the token's `cnf.jkt`, and answers each failure code with the error ADR-1627 decision 6 names.**

1. **Names and registration.** `DPoPAuthenticationDefaults.AuthenticationScheme` is `DPoP`, with
   `DPoPAuthenticationOptions`, the internal `DPoPAuthenticationHandler` and `DPoPAuthenticationEvents`.
   `AddDPoPAuthentication` has the four overloads of `AddJwtAuthentication`
   ([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md) decision 2,
   [ADR-1634](1634-the-bearer-scheme-binds-an-authority-through-an-addjwtauthentication-overload-whose-action-also-receives-the-applications-services.md)).
2. **Options.** `ValidationParameters`, refused at start as ADR-1622 decision 4 refuses the `Bearer` scheme's;
   `SaveToken`; `ProofAlgorithms`, which the host states, each name fit for a quoted `algs`; `ProofLifetime`,
   5 minutes by default, more than zero and at most 1 hour; and `RequireNonce`, `false` by default (ADR-1631
   decision 2).
3. **Headers.** The token is the `token68` of exactly one `Authorization` value of the scheme `DPoP`, in any case:
   none or another scheme is no result, and two values, a blank one or `DPoP` alone is malformed. The proof is the
   one value of the `DPoP` header: none, two or an empty one fails with `invalid_dpop_proof` before the token is
   validated. Neither comes from a query or a body, and there is no `OnMessageReceived`.
4. **Order.** The token first; its `cnf.jkt` is the `ExpectedJwkThumbprint` and the token the proof's
   `AccessToken`, so `ath` is checked, an unbound token is refused, and a refused token's proof takes no replay
   entry.
5. **The request.** `htm` is the request's method and `htu` its scheme, host, path base and path; behind a proxy the
   forwarded headers middleware sets them, and the scheme reads no `X-Forwarded-*` header.
6. **Answers.** No answer carries an `error_description`, a reason or the token
   ([ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md) decision 5), and `algs` lists `ProofAlgorithms` in order:

   | Case | Answer |
   | --- | --- |
   | No credentials | 401, `DPoP algs="…"` |
   | A malformed `Authorization` header | 400, `DPoP error="invalid_request", algs="…"` |
   | A refused token, `dpop_binding_mismatch`, or a failure `OnTokenValidated` sets | 401, `error="invalid_token"` |
   | No proof or two, `invalid_dpop_proof`, `dpop_proof_replayed` or another code | 401, `error="invalid_dpop_proof"` |
   | `use_dpop_nonce` | 401, `error="use_dpop_nonce"` |
   | `replay_cache_unavailable`, `nonce_service_unavailable` or a key source outage | 503, a problem details body with its `code` |

7. **Nonce.** When the request validator's result carries a `Nonce`, the response carries it in one `DPoP-Nonce`
   header with `Cache-Control: no-store`, whatever its status.
8. **Events and logs.** `OnTokenValidated`, `OnAuthenticationFailed`, `OnChallenge` and `OnForbidden`, as
   [ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md) decision 4 describes them; a refused token or proof is logged at information level with
   its code, never the token or the proof.
9. **The `Bearer` scheme.** It refuses a valid token whose `cnf` holds a string `jkt` with `invalid_token`
   (ADR-1632 decision 7), and answers `replay_cache_unavailable` with 503 (ADR-1630 decision 6).

## Options considered

- **(a) The proof first.** Rejected: the `cnf.jkt` is unknown until the token is validated, and a refused token's
  proof would take a replay entry.
- **(b) One scheme for both kinds of credentials.** Rejected: a host's policy names the schemes it accepts, and each
  challenge keeps the error of its own credentials (RFC 9449 §7.2).
- **(c) `htu` from a configured origin.** Rejected: the forwarded headers middleware already says which proxy the
  host trusts, and a second setting can disagree with it.
- **(d) The token, then the proof, answered by code.** Chosen.

## Consequences

- A host accepts DPoP-bound tokens with one call, and a client learns from `algs` how to sign its proofs.
- Smell: a proof validated before its token, an `error_description`, a bound token accepted as a bearer token, or a
  store outage answered with 401.

## References

- ADR-1621 to ADR-1624, ADR-1627, ADR-1630 to ADR-1632 and ADR-1634, linked above
- RFC 9449 (DPoP) §4.3, §7.1 and §7.2
- [#133](https://github.com/NCodeGroup/Jose/issues/133) (this decision)
