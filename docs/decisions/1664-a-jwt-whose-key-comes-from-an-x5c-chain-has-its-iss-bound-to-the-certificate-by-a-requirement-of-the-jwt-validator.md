# 1664. A JWT whose key comes from an x5c chain has its iss bound to the certificate by a requirement of the JWT validator

- **Status:** Accepted (amended by 1677)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1652

## Context

[ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md)
decision 3 gives `NCode.Jwt.SdJwt` a resolver that takes a token's key from its `x5c` header parameter (RFC 7515
§4.1.6) once the chain builds to the caller's trust anchors, and `UseX509CertificateChain` sets it on any
`JwtValidationParameters`. Under that mechanism the certificate's subject is the issuer, and the token's `iss` is not
authenticated by it (draft-ietf-oauth-sd-jwt-vc-28 §2.5), so decision 4 accepts an `iss` only when it equals a URI
Subject Alternative Name of the end-entity certificate. The resolver records the certificate's names in the
validation's property bag, and the SD-JWT verifier binds the `iss` of the issuer-signed JWT to them.

A JWT that isn't an SD-JWT, validated through `IJwtValidator` with the same parameters, takes the certificate's key with
no such binding, and the record of the names is internal to `NCode.Jwt.SdJwt`, so an `IX509ChainKeyResolver` of the
caller's own can't record it.
[ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)
expresses each rule of the JWT validator as a requirement record of `NCode.Jwt.Abstractions` that a handler of
`NCode.Jwt` judges.

## Decision

**The binding of `iss` to an `x5c` certificate is a requirement of the JWT validator, which `UseX509CertificateChain`
adds to the parameters it configures, so every JWT whose key comes from an `x5c` chain, an SD-JWT's issuer-signed JWT
or any other, has its `iss` bound by one handler.**

1. **The record.** `X509ChainIssuer`, the end-entity certificate's subject and URI Subject Alternative Names, is a
   public record of `NCode.Jwt.Abstractions`, and an `IX509ChainKeyResolver` records it in the validation's property
   bag under `X509ChainIssuer.PropertyKey`.
2. **The requirement.** `X509ChainIssuerRequirement` in `NCode.Jwt.Abstractions` is judged by a handler of
   `NCode.Jwt` that `AddJwtLibrary` registers. A validation whose property bag holds no `X509ChainIssuer` fails with
   `invalid_certificate`; an `iss` that is present and isn't a string that equals one of the record's URI names
   ordinally fails with `invalid_issuer`; a token without `iss` passes.
3. **`UseX509CertificateChain`.** It adds the requirement once, and its key resolution answers the resolver's keys as
   they are: the handler is the one place that refuses a resolution that records no certificate.
4. **Amends ADR-1652 decision 4.** The binding is the JWT validator's, for any JWT. The SD-JWT verifier takes the
   validator's failure as it takes any other, and reads the record only to give its subject as
   `IssuerCertificateSubject`.

## Options considered

- **(a) Each verifier binds `iss` itself, as the SD-JWT verifier does.** Rejected: a JWT validated through
  `IJwtValidator` stays unbound, and each consumer of the record repeats the rule.
- **(b) The handler reads the names from the certificate of the key that verified the token, with no record.**
  Rejected: a configured key that carries a certificate would bind `iss` too, and the record is what marks a key that
  the `x5c` mechanism resolved.
- **(c) `UseX509CertificateChain` keeps refusing a resolution that records no certificate, beside the handler.**
  Rejected: two implementations of one rule, which can drift.
- **(d) The requirement, added by `UseX509CertificateChain` (chosen).** One handler binds `iss` for every token whose
  key the `x5c` mechanism resolves, and a resolver of the caller's own records the public record.

## Consequences

- A JWT validated with `UseX509CertificateChain` whose `iss` isn't a URI name of its certificate fails with
  `invalid_issuer` from `IJwtValidator`, and the SD-JWT verifier fails a presentation with the same code.
- The resolver and `UseX509CertificateChain` stay in `NCode.Jwt.SdJwt` (ADR-1652 decision 3); a record of its own
  decides whether they move to the `NCode.Jwt` pair, where ADR-1154 places a key resolver.
- A caller who removes the requirement from `Requirements` removes the binding: a policy the caller states.
- Smell: code other than the handler that compares `iss` with an `x5c` certificate, or an `x5c` key resolution
  configured without the requirement.

## References

- [ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md):
  An SD-JWT VC issuer's key comes from an x5c chain to a stated trust anchor or from its JWT VC Issuer Metadata through
  NCode.Jose.Discovery
  — the `x5c` mechanism, which this record amends
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — requirements and handlers
- [draft-ietf-oauth-sd-jwt-vc-28](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.html) §2.5, read on
  2026-12-13, and [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) §4.1.6
- `src/NCode.Jwt/Validation/Handlers/X509ChainIssuerRequirementHandler.cs`
- [#239](https://github.com/NCodeGroup/Jose/issues/239) (this decision)
