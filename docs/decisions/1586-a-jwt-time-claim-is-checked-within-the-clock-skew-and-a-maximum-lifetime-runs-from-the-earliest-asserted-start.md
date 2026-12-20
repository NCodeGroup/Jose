# 1586. A JWT time claim is checked within the clock skew, and a maximum lifetime runs from the earliest asserted start

- **Status:** Accepted (amended by 1587)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

RFC 7519 §4.1.4 to §4.1.6 define `exp` (the time on or after which a JWT must not be accepted), `nbf` (the time before
which it must not be accepted) and `iat` (the time it was issued, which can be used to determine its age). They let a
validator allow a small leeway for clock skew. RFC 7523 §3 lets a server reject an `exp` unreasonably far in the future
and an `iat` unreasonably far in the past.

A lifetime measured from `iat` holds only when `iat` itself is validated, because the issuer chooses it: a token that
claims an `iat` far in the future, or an `exp` far past its real start, passes a check that trusts the claims it
measures. A validator that compares the claims one at a time, or treats an unreadable claim as absent, fails open.

This record holds, as the product's own, the JWT lifetime rules that
[NCodeGroup/identity ADR-1187](https://github.com/NCodeGroup/identity/blob/v0.10.0/docs/decisions/1187-a-client-signed-jwt-is-short-lived-its-lifetime-capped-from-its-earliest-asserted-start.md)
states for its callers, read at `v0.10.0` on 2026-12-06.

## Decision

**Every time claim a JWT carries is validated against the validation time within one clock skew, and an optional maximum
lifetime is measured from the token's earliest asserted start.**

1. **The caller adds the rules.** `ValidateTokenLifeTime()` or
   `ValidateTokenLifeTime(Action<ValidateTokenLifeTimeOptions>)` on `JwtValidationParameters` adds a
   `TokenLifetimeRequirement`, which the internal `TokenLifetimeRequirementHandler` of `NCode.Jwt` applies. The
   requirement captures `JwtValidationParameters.ClockSkew` (default 5 minutes) when it is added; a skew set afterwards
   doesn't reach it. `ValidateTokenLifeTimeOptions` defaults to `RequireExpirationTime` `true`, `MaxLifetime` `null` (no
   maximum), and `RequireNotBefore` and `RequireIssuedAt` `false`. A validation without the requirement checks no time
   claim
   ([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)).
2. **A present time claim is valid or the token fails.** Each of `nbf`, `iat` and `exp` that is present must be a
   `NumericDate`, read with `TryGetNumericDate`
   ([ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md));
   otherwise the token fails `invalid_lifetime`, "The token's '<claim>' claim is not a valid NumericDate.", whether or
   not the claim is required and whatever the maximum.
3. **Required claims.** `exp` is required when `RequireExpirationTime` is `true` or `MaxLifetime` is set, because a
   maximum can't hold for a token that never expires; `nbf` when `RequireNotBefore`; `iat` when `RequireIssuedAt`. A
   missing required claim fails `invalid_lifetime` with a reason that names it ("missing a not-before time", "missing an
   issued-at time", "missing an expiration time"). `nbf` and `iat` are optional by default because RFC 7519 makes them
   optional.
4. **Order of the times.** An `nbf` after `exp` fails `invalid_lifetime`; an `nbf` equal to `exp` passes. `iat` is
   compared with neither `nbf` nor `exp`.
5. **One clock skew, both ways.** The validation time `t` is the validator's `TimeProvider` UTC time truncated to whole
   seconds, and `S` is the captured skew. `nbf` later than `t + S` fails `not_yet_valid`; `iat` later than `t + S` fails
   `not_yet_valid` ("issued in the future"); `exp` earlier than `t - S` fails `expired`. Each bound is inclusive: an
   `nbf` or `iat` equal to `t + S`, and an `exp` equal to `t - S`, pass. An `iat` in the past is bounded only by the
   maximum (decision 6).
6. **The maximum runs from the earliest asserted start.** With `MaxLifetime` set, the start is the earlier of `iat` and
   `nbf`, or the one present; a token that asserts neither starts at `t + S`. The token fails `invalid_lifetime`, "The
   token's lifetime exceeds the maximum of '<maximum>'.", when `exp` minus the start is more than `MaxLifetime`; a
   lifetime equal to it passes. The maximum carries no skew of its own: `S` enters it only as the start of a token that
   asserts neither claim, whose `exp` may be up to `t + S + MaxLifetime`.
7. **The first failure decides.** The checks run in this order, and the first that fails gives the result: the reads of
   `nbf`, `iat`, `exp`; the required `nbf`, `iat`, `exp`; `nbf` after `exp`; `nbf` in the future; `iat` in the future;
   `exp` in the past; the maximum. Each code is a `JwtValidationFailureCodes` constant
   ([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)).
8. **A CWT follows the same rules.** The CWT claims reader refuses a present `nbf`, `iat` or `exp` that is not a
   `NumericDate` (ADR-1563 decision 5), and `DefaultCwtValidator` applies decisions 3 to 7 to a CWT's `nbf`, `iat` and
   `exp` in the same order, under `CwtValidationParameters`' own `ClockSkew`, `RequireExpirationTime`, `MaxLifetime`,
   `RequireNotBefore` and `RequireIssuedAt`, with its own failure codes and reasons, as
   [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md)
   decision 6 says.

## Options considered

- **(a) `exp` minus the validation time only**, Okta's rule and Nimbus's `expMaxAhead`. Subsumed: it bounds the
  remaining window but accepts an arbitrarily stale pre-minted token, and decision 6 reduces to it, plus `S`, for a
  token that asserts no start.
- **(b) `exp` minus `iat`, falling back to the validation time.** Rejected: a caller-chosen `iat` games it unless `iat`
  is validated, and it ignores an earlier `nbf`.
- **(c) An age bound, the validation time minus `iat`.** Rejected: it leaves a far-future `exp` unbounded, and decision
  6 bounds age too.
- **(d) Treating a present but unreadable claim as absent.** Rejected: it fails open (ADR-1563).
- **(e) Adding `S` to the maximum.** Rejected: the maximum is a length between two times the issuer asserts, with no
  clock reading in it, so a skew there only lengthens every allowed lifetime.
- **(f) Requiring `iat` or `nbf` by default.** Rejected: RFC 7519 makes both optional and the maximum holds without
  them, since a token that asserts neither starts at `t + S`.
- **(g) The rules above (chosen).** A maximum runs from the earliest start the token asserts, so neither a caller-chosen
  `iat` nor an earlier `nbf` lengthens a lifetime, and an unreadable claim fails closed.

## Consequences

- A token with an unreadable time claim is refused even when no claim is required.
- A token issued up to `S` ahead passes, and the default `S` is five minutes, so a caller that holds issuers to a
  tighter bound, such as FAPI 2.0 §5.3.2.1's 60 seconds, sets `ClockSkew` before it adds the requirement.
- With a maximum, a token that has not expired became valid no earlier than `t - S - MaxLifetime`, so the maximum bounds
  its age as well, and a record kept until `exp + S`, such as a replay record, is bounded too.
- Without a maximum, nothing bounds how far in the past `iat` or `nbf` lies.
- A token whose `iat` is after its `exp` passes while its `exp` is within `S`.
- Smell: a caller that compares `nbf`, `iat`, `exp` or a lifetime itself instead of adding the requirement, or a time
  claim read through a lenient reader.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — lifetime policy lives in a requirement
- [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md) — the
  CWT validator's lifetime rule
- [ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md):
  A NumericDate and a whole number a remote party sends are read strictly through the readers of NCode.Jose.Json
  — strict reads of a `NumericDate`
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) — the
  failure codes
- [NCodeGroup/identity ADR-1187](https://github.com/NCodeGroup/identity/blob/v0.10.0/docs/decisions/1187-a-client-signed-jwt-is-short-lived-its-lifetime-capped-from-its-earliest-asserted-start.md)
  — the rules for its callers, read at `v0.10.0`
- `src/NCode.Jwt.Abstractions/Validation/Requirements/TokenLifetimeRequirement.cs`,
  `src/NCode.Jwt.Abstractions/Validation/ValidateTokenLifeTimeOptions.cs`,
  `src/NCode.Jwt.Abstractions/Validation/JwtValidationParametersExtensions.cs`,
  `src/NCode.Jwt/Validation/Handlers/TokenLifetimeRequirementHandler.cs`,
  `src/NCode.Cwt/Validation/DefaultCwtValidator.cs`, `tests/NCode.Jwt.Tests/DefaultJsonWebTokenServiceTests.cs`
- [RFC 7519 §4.1.4–4.1.6](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4)
- [RFC 7523 §3](https://datatracker.ietf.org/doc/html/rfc7523#section-3)
- [FAPI 2.0 Security Profile §5.3.2.1](https://openid.net/specs/fapi-security-profile-2_0-final.html)
- [#66](https://github.com/NCodeGroup/Jose/issues/66) (this decision)
