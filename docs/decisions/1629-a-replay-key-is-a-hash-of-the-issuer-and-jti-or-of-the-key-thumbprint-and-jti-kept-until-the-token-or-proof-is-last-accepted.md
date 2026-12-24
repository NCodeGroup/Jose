# 1629. A replay key is a hash of the issuer and jti, or of the key thumbprint and jti, kept until the token or proof is last accepted

- **Status:** Accepted (amended by 1716)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 7519 §4.1.7: an application that uses several issuers prevents `jti` collisions among their values. RFC 9449
§11.1: store a proof's `jti` for the window in which it would be accepted, or only a hash of it. RFC 7638 defines the
JWK thumbprint, and `DPoPProof.JwkThumbprint` is its base64url SHA-256 form
(`src/NCode.Jose.Abstractions/DPoP/DPoPProof.cs`, `NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12).

`TokenLifetimeRequirementHandler` refuses a token whose `exp` is more than the requirement's `ClockSkew` in the past
(`src/NCode.Jwt/Validation/Handlers/TokenLifetimeRequirementHandler.cs`, `NCodeGroup/Jose` branch `main` at cf092a2,
read 2026-12-12). It reads the time truncated to the whole second
(`src/NCode.Jose.Time/TimeProviderExtensions.cs`, same branch and date;
[ADR-1566](1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md)),
so a token whose `exp` plus the skew has passed by less than a second is still accepted.
`DefaultDPoPProofService` accepts a proof whose `iat` is within `Lifetime` of the time either way
(`src/NCode.Jose/DPoP/DefaultDPoPProofService.cs`, `NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12).
[ADR-1587](1587-a-clock-skew-widens-a-time-bound-only-as-far-as-datetimeoffsets-range-and-never-wraps-or-throws.md)
widens a time bound only as far as `DateTimeOffset`'s range;
[ADR-1588](1588-the-jwt-validator-refuses-a-negative-clock-skew-as-every-other-validator-in-the-product-does.md) has the
JWT validator throw `ArgumentException` for a misconfiguration before it reads the token.

`DefaultJwtValidator` runs each registered handler in turn over one `JwtValidationContext`
(`src/NCode.Jwt/Validation/DefaultJwtValidator.cs`, `NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12), and a
requirement is a record a handler judges
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)).

## Decision

**A replay key is a purpose prefix and the base64url SHA-256 of a JWT's issuer and `jti`, or of a DPoP proof's JWK
thumbprint and `jti`, and its entry is kept until the last instant the token or proof is accepted: `exp` plus the clock
skew and one second, or `iat` plus the proof's `Lifetime`.**

1. **The key's shape.** The purpose, a colon, then the base64url without padding of the SHA-256 of the parts, each
   written as its UTF-8 byte length in a 4-byte big-endian unsigned integer followed by its UTF-8 bytes, so two
   different lists of parts never give one input. The purpose is `jwt` or `dpop`, so a key is `jwt:` or `dpop:`
   followed by 43 characters. A cache holds a hash, never a `jti` (RFC 9449 §11.1), and the keys of one purpose have one
   length whatever a token sends.
2. **A JWT's parts.** Its `iss` and its `jti`, as sent and case-sensitive (RFC 7519 §4.1.7), so one `jti` from two
   issuers gives two keys.
3. **A proof's parts.** `DPoPProof.JwkThumbprint` and `DPoPProof.Jti`, so one client's `jti` never collides with another
   key's; `IDPoPRequestValidator` adds the key
   ([ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)),
   and a held key is refused with `dpop_proof_replayed`.
4. **A JWT's entry.** It expires at `exp` plus the largest `ClockSkew` of the parameters' `TokenLifetimeRequirement`s
   plus one second, widened only as far as `DateTimeOffset`'s range
   ([ADR-1587](1587-a-clock-skew-widens-a-time-bound-only-as-far-as-datetimeoffsets-range-and-never-wraps-or-throws.md)):
   the handler reads the time in whole seconds, so the entry lasts at least until the last instant
   `TokenLifetimeRequirementHandler` accepts the token.
5. **A proof's entry.** It expires at `DPoPProof.IssuedAt` plus the `Lifetime` of the request's
   `DPoPProofValidationParameters`, widened the same way: the last instant `TryValidateProof` accepts the proof.
   `Lifetime` already allows for clock skew in both directions, so nothing more is added.
6. **The JWT requirement.** `TokenReplayRequirement`, a sealed record with no members in `NCode.Jwt.Abstractions`,
   namespace `NCode.Jwt.Validation`, added by `ValidateTokenReplay()` of `JwtValidationParametersExtensions` and judged
   by `TokenReplayRequirementHandler` (internal, `NCode.Jwt`), which `AddJwtLibrary` registers and which adds the key
   through `IReplayCache.TryAddAsync`
   ([ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md)).
   A token without a non-empty string `iss` or `jti` fails with `invalid_claim`; a token whose key the cache holds fails
   with `token_replayed`, the value of the constant `JwtValidationFailureCodes.TokenReplayed`, which extends the open
   vocabulary of
   [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)
   decision 1 without amending it.
7. **Last.** `DefaultJwtValidator` runs `TokenReplayRequirementHandler` after every other handler, and the handler adds
   the key only when nothing has failed and every requirement but its own has succeeded; otherwise it leaves its
   requirement pending, and the token fails as one with a pending requirement does. A token another check refuses takes
   no entry.
8. **A lifetime is required.** `DefaultJwtValidator` throws `ArgumentException` before it reads the token when the
   parameters hold a `TokenReplayRequirement` but no `TokenLifetimeRequirement` whose `RequireExpirationTime` is `true`
   or whose `MaxLifetime` is set, as it refuses a negative clock skew
   ([ADR-1588](1588-the-jwt-validator-refuses-a-negative-clock-skew-as-every-other-validator-in-the-product-does.md)):
   without `exp` an entry has no end.

## Options considered

- **(a) The raw `jti` as the key.** Rejected: one `jti` from two issuers collides, and a cache keeps strings of a
  sender's chosen size, which RFC 9449 §11.1 warns against.
- **(b) The parts joined by a separator.** Rejected: a separator inside an `iss` makes two pairs one key; a length
  before each part does not.
- **(c) A proof keyed by its `jti` alone, or by its `htu` and `jti` as RFC 9449 §11.1 words it.** Rejected: one client's
  `jti` could block another client's proof; the thumbprint scopes the key to the signer, and a proof is accepted only at
  its own `htu`.
- **(d) A fixed retention, such as an hour.** Rejected: shorter than a token's acceptance reopens replay, and longer
  fills the bound.
- **(e) The replay handler in registration order.** Rejected: a token refused by a later check, such as one presented to
  a second validation with another audience, would take an entry and be refused as a replay where it is valid.
- **(f) Hashed, length-prefixed keys kept until the last accepted instant, judged last.** Chosen.

## Consequences

- Validations that share one cache accept a token once between them.
- Smell: a key that holds a raw `jti`, an entry that ends before the last accepted instant, or an entry added before
  another requirement is judged.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — JWT validation by requirements and handlers
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) —
  machine-readable failure codes
- [ADR-1566](1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md):
  NCode.Jose.Json holds the JSON value model and its strict readers, and NCode.Jose.Time the whole-second time helpers
  — the whole-second time helpers
- [ADR-1587](1587-a-clock-skew-widens-a-time-bound-only-as-far-as-datetimeoffsets-range-and-never-wraps-or-throws.md) —
  a clock skew never wraps or throws
- [ADR-1588](1588-the-jwt-validator-refuses-a-negative-clock-skew-as-every-other-validator-in-the-product-does.md) — a
  negative clock skew is refused
- [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md):
  The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can
  replace
  — the DPoP request validator
- [ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md):
  A replay cache adds a key with an expiry only if it is absent, in one atomic call, and its in-memory default is
  bounded
  — the replay cache
- RFC 7519 (JWT) §4.1.7
- RFC 7638 (JWK Thumbprint)
- RFC 9449 (DPoP) §11.1
- `src/NCode.Jose.Abstractions/DPoP/DPoPProof.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- `src/NCode.Jwt/Validation/Handlers/TokenLifetimeRequirementHandler.cs` (`NCodeGroup/Jose` branch `main` at cf092a2,
  read 2026-12-12)
- `src/NCode.Jose.Time/TimeProviderExtensions.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- [#129](https://github.com/NCodeGroup/Jose/issues/129) (this decision)
