# 1659. A negative clock skew fails the ASP.NET Core schemes at start, and a negative DPoP proof lifetime throws before a proof is read

- **Status:** Accepted (amended by 1671)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1580, 1588, 1622, 1627

## Context

[ADR-1588](1588-the-jwt-validator-refuses-a-negative-clock-skew-as-every-other-validator-in-the-product-does.md) has
`DefaultJwtValidator` throw `ArgumentException` before it reads a token when the parameters' `ClockSkew`, or the
`ClockSkew` of a `TokenLifetimeRequirement` or `CertificateLifetimeRequirement` among their requirements, is negative,
and its decision 2 checks every skew the validator reads. `AuthenticationTimeRequirement` carries a `ClockSkew` too,
which `AuthenticationTimeRequirementHandler` adds to the maximum age, and the validator doesn't check it.

The `Bearer` and `DPoP` schemes of `NCode.Jwt.AspNetCore` validate each token under the `ValidationParameters` of their
options, which
[ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
decision 4 checks when the host starts for four parts of a stated policy, and
[ADR-1640](1640-the-dpop-scheme-validates-the-token-then-its-proof-and-answers-each-failure-code-as-rfc-9449-names-it.md)
decision 2 checks the `DPoP` scheme's the same way. A negative skew passes that check, so the host starts, and the
validator throws for every request that carries a token, which ASP.NET Core answers with 500.

`DPoPProofValidationParameters.Lifetime` bounds how far a proof's `iat` may lie from the time, either way
([ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md)
decisions 3 and 4), and `IDPoPRequestValidator` keeps a proof's replay entry until its `iat` plus that lifetime
([ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md)
decision 5). A negative lifetime refuses every proof as `invalid_dpop_proof`, so a server's error reads as its
clients', and `TimeSpan.MinValue` overflows the entry's end. ADR-1580 decision 3 reports every refusal of
`TryValidateProof` by its result, and
[ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)
decision 4 starts the request validator with that call.

## Decision

**A negative clock skew in the validation parameters of the `Bearer` or `DPoP` scheme fails the host's start, the JWT
validator refuses a negative `AuthenticationTimeRequirement` skew as it refuses the others, and `TryValidateProof` and
`IDPoPRequestValidator.ValidateAsync` throw `ArgumentException` for a negative proof lifetime before they read the
proof.**

1. **Every skew the validator reads.** `DefaultJwtValidator.ValidateAsync` throws ADR-1588's `ArgumentException`, "The
   clock skew must not be negative.", naming `parameters`, also when an `AuthenticationTimeRequirement` among the
   requirements has a negative `ClockSkew`. Its `MaxAge` is no skew, and this record leaves it as it is.
2. **Refused at start.** The options validator of each scheme adds a failure for a negative `ClockSkew` of the
   parameters and one for each `TokenLifetimeRequirement`, `CertificateLifetimeRequirement` or
   `AuthenticationTimeRequirement` whose `ClockSkew` is negative, after ADR-1622 decision 4's four, each naming the
   scheme and the setting. A scheme refuses each skew its validator throws for, so a host that starts never answers
   500 for one.
3. **One set, checked twice.** `NCode.Jwt.AspNetCore` references no implementation package
   ([ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md)),
   so its options validator names the three requirement types itself. A test in each package compares the requirement
   types of `NCode.Jwt.Abstractions` that have a `ClockSkew` with the ones its check names, so a type added later fails
   both tests until both checks name it.
4. **The proof's lifetime.** `DefaultDPoPProofService.TryValidateProof` throws `ArgumentNullException` for a null
   `proofJwt` or `parameters`, and `ArgumentException`, "The DPoP proof lifetime must not be negative.", naming
   `parameters`, before it reads the proof. `DefaultDPoPRequestValidator.ValidateAsync` throws the same
   `ArgumentException` before it calls the proof service, so a proof service the host registers never sees a negative
   lifetime and no replay entry overflows. A refused proof is still a result, as ADR-1580 decision 3 has it.
5. **Zero is allowed.** A zero skew compares each bound with the validation time exactly (ADR-1588 decision 4), and a
   zero lifetime accepts a proof whose `iat` is the validation time. The `DPoP` scheme's `ProofLifetime` stays more
   than zero (ADR-1640 decision 2), a rule of the scheme, not of the proof service.
6. **Amends.** This record amends ADR-1588's decision, which names two lifetime requirements; ADR-1622 decision 4,
   which lists four refusals; ADR-1580 decision 3, which reports every refusal of `TryValidateProof` by its result; and
   ADR-1627 decision 4, whose order starts with `TryValidateProof`.

## Options considered

- **(a) Leave a negative skew to the first request.** Rejected: every request that carries a token answers 500, and
  the error shows only in the logs of a host that is already serving.
- **(b) Refuse it in the setters and the record constructors.** Rejected: ADR-1588 decision 3 keeps the parameter
  types data-only.
- **(c) Report a negative proof lifetime as a refused proof.** Rejected: a setting, not the proof, fails, and a client
  can't tell its error from the server's (ADR-1588 decision 1).
- **(d) One public check in `NCode.Jwt.Abstractions` that both packages call.** Rejected: it adds public API for an
  internal rule, and the abstractions carry no validation logic (ADR-1588 decision 3).
- **(e) Refuse a skew at start and throw for a lifetime before the proof is read.** Chosen.

## Consequences

- A host with a negative skew fails to start with a message that names the scheme and the setting, and a server with a
  negative proof lifetime gets an `ArgumentException` from its first validation.
- Smell: a clock skew or lifetime the product reads without refusing a negative one, or a scheme that starts under a
  policy its validator throws for.

## References

- ADR-1580, ADR-1588, ADR-1622 and ADR-1627 (amended), and ADR-1621, ADR-1629 and ADR-1640, linked above
- [#164](https://github.com/NCodeGroup/Jose/issues/164) and [#177](https://github.com/NCodeGroup/Jose/issues/177)
  (this decision)
