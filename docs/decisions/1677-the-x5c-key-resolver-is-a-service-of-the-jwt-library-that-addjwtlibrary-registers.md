# 1677. The x5c key resolver is a service of the JWT library that AddJwtLibrary registers

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1652, 1664

## Context

[ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md)
decision 3 gives `NCode.Jwt.SdJwt` a key resolver, `IX509ChainKeyResolver`, that takes a token's key from its `x5c`
header parameter (RFC 7515 §4.1.6) once the chain builds to the trust anchors the caller names, and
`UseX509CertificateChain` sets it on any `JwtValidationParameters`.
[ADR-1664](1664-a-jwt-whose-key-comes-from-an-x5c-chain-has-its-iss-bound-to-the-certificate-by-a-requirement-of-the-jwt-validator.md)
binds the `iss` of every JWT whose key that mechanism resolves through `X509ChainIssuerRequirement`, a requirement of
`NCode.Jwt.Abstractions` that a handler of `NCode.Jwt` judges, and leaves to a record of its own whether the resolver
moves to the `NCode.Jwt` pair.
[ADR-1668](1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md)
builds the chain through `X509AnchoredChain` of `NCode.Jose.Abstractions`, which both JWT packages reference.

Nothing in the mechanism is SD-JWT's: the resolver reads a JWS header, builds a chain and records the certificate's
names for the JWT validator, and a host that validates a plain JWT signed under an `x5c` chain, such as a client
assertion or a request object, has no use for the selective-disclosure package or its `AddSdJwt`.
[ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)
places the contracts and fluent builders of JWT validation in `NCode.Jwt.Abstractions` and the key resolver among the
implementations of `NCode.Jwt`.

## Decision

**`IX509ChainKeyResolver` and `UseX509CertificateChain` are contracts of `NCode.Jwt.Abstractions`, in the namespace
`NCode.Jwt.Validation`, and their default, `DefaultX509ChainKeyResolver`, is an internal service of `NCode.Jwt` that
`AddJwtLibrary` registers, so any JWT takes its key from `x5c` without `NCode.Jwt.SdJwt`.**

1. **Amends ADR-1652 decision 3 and ADR-1664's consequences.** The resolver is `NCode.Jwt`'s, not
   `NCode.Jwt.SdJwt`'s, and reads the header, builds the chain and answers the key as ADR-1652 decision 3 says, for
   any JWT. ADR-1664's consequences leave to a record of its own whether the resolver and `UseX509CertificateChain`
   stay in `NCode.Jwt.SdJwt`; this record places them in the `NCode.Jwt` pair. The SD-JWT verifier takes the resolver
   through the issuer-signed JWT's parameters, as it takes any key resolution, and `AddSdJwt` registers no resolver of
   its own.
2. **The contracts.** `IX509ChainKeyResolver` and `X509ChainKeyResolverExtensions` sit beside `X509ChainIssuer` and
   `X509ChainIssuerRequirement` in `NCode.Jwt.Validation`, so one namespace holds the mechanism's contract, its record
   and its requirement. `UseX509CertificateChain` is a fluent builder of the parameters, which ADR-1154 places in the
   abstractions: it checks its arguments, sets the key resolution and appends the requirement.
3. **The registration.** `AddJwtLibrary` registers the default with `TryAddSingleton`, so a resolver a host registers
   first replaces it. The default reads the clock through the `TimeProvider` and makes the key through the
   `ISecretKeyFactory` that the JOSE and Secrets libraries register.
4. **The tests.** `NCode.Jwt.Tests` tests the resolver and the builder over a test certificate authority of its own,
   made in memory as the SD-JWT tests' one is, and the SD-JWT tests keep their end-to-end tests of a credential signed
   under an `x5c` chain.

## Options considered

- **(a) Leave them in `NCode.Jwt.SdJwt`.** Rejected: a plain JWT's `x5c` key then needs the selective-disclosure
  package and its registration, though nothing in the mechanism is SD-JWT's.
- **(b) A package of its own for `x5c` keys.** Rejected: a package and its release for one resolver that any JWT host
  may use, over contracts the JWT pair holds already.
- **(c) Forwarders left in `NCode.Jwt.SdJwt`.** Rejected: two public entry points to one mechanism, in a pre-release
  product that changes its API in place
  ([ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
- **(d) Contracts in `NCode.Jwt.Abstractions`, the default in `NCode.Jwt` (chosen).** Where ADR-1154 places every
  other part of JWT validation, beside the requirement that binds `iss` (ADR-1664).

## Consequences

- A host that calls `AddJwtLibrary` resolves `IX509ChainKeyResolver` and validates any JWT under
  `UseX509CertificateChain`; the SD-JWT verifier keeps its behavior.
- `NCode.Jwt.Abstractions` holds the resolver's public types, and `NCode.Jwt.SdJwt` holds none of them.
- Smell: an `x5c` key resolver that a package other than `NCode.Jwt` registers, or a second reading of `x5c` beside
  `DefaultX509ChainKeyResolver`.

## References

- [ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md):
  An SD-JWT VC issuer's key comes from an x5c chain to a stated trust anchor or from its JWT VC Issuer Metadata through
  NCode.Jose.Discovery
  — the `x5c` mechanism, which this record amends
- [ADR-1664](1664-a-jwt-whose-key-comes-from-an-x5c-chain-has-its-iss-bound-to-the-certificate-by-a-requirement-of-the-jwt-validator.md):
  A JWT whose key comes from an x5c chain has its iss bound to the certificate by a requirement of the JWT validator
  and
  [ADR-1668](1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md)
  — the binding of `iss`, whose consequences this record amends, and the build of the chain
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — where the contracts and implementations of JWT validation live
- `src/NCode.Jwt.Abstractions/Validation/IX509ChainKeyResolver.cs` and
  `src/NCode.Jwt/Validation/DefaultX509ChainKeyResolver.cs`
- [#258](https://github.com/NCodeGroup/Jose/issues/258) (this decision)
