# 1671. A JWT policy no token can pass is refused by its builders, by the validator before it reads a token and by the ASP.NET Core schemes at start

- **Status:** Accepted (amended by 1682)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1622, 1659

## Context

A `JwtValidationParameters` policy can refuse every token while it looks stated: an `AuthenticationTimeRequirement`
whose `MaxAge` is negative fails each as `invalid_auth_time`, a `TokenLifetimeRequirement` whose `MaxLifetime` is zero
or less each as `invalid_lifetime`, a claim value or token type requirement with no value each, and a scheme whose
algorithm list names an unregistered algorithm, such as a misspelt `HS265`, each token that needs it. A server's
misconfiguration then reads as its clients' bad tokens.
[ADR-1659](1659-a-negative-clock-skew-fails-the-aspnet-core-schemes-at-start-and-a-negative-dpop-proof-lifetime-throws-before-a-proof-is-read.md)
refuses a negative clock skew in the validator before it reads a token and in the `Bearer` and `DPoP` schemes at start,
and leaves `MaxAge` as it is.
[ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
decision 4 refuses at start a scheme that names no signature algorithm, but accepts any name. `DefaultCwtValidator`
refuses a `MaxLifetime` that isn't positive, and the token profiles a negative `max_age`, a maximum lifetime that isn't
positive and an empty issuer or audience set, through `TokenProfileArguments`
([ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md)),
while the builders of `JwtValidationParametersExtensions` check nothing: a null collection throws
`NullReferenceException`, and a null value surfaces as a requirement constructor's exception, which names the
constructor's parameter.

## Decision

**A policy no token can pass is refused where it is written: each builder of `JwtValidationParametersExtensions`
checks its arguments under its own parameter names, `ClaimValueRequirement` and `TokenTypeRequirement` refuse an empty
set, the JWT validator refuses a negative `MaxAge` or a `MaxLifetime` of zero or less before it reads a token, and the
`Bearer` and `DPoP` schemes refuse those maximums and every unregistered algorithm when the host starts.**

1. **Before the token is read.** `DefaultJwtValidator.ValidateAsync` throws `ArgumentException` naming `parameters`,
   after ADR-1659's check of the skews: "The maximum age must not be negative." for a negative `MaxAge`, and "The
   maximum lifetime must be positive.", the CWT validator's message, for a `MaxLifetime` of zero or less. A zero
   `MaxAge` is allowed: `max_age=0` asks for a fresh authentication (OpenID Connect Core 1.0 §3.1.2.1).
2. **The builders.** Each throws before it changes the parameters, naming its own parameter: `ArgumentNullException`
   for a null receiver, `parameters`, or argument; `ValidateIssuer` and `ValidateAudience` check their values through
   `TokenProfileArguments`, as the profiles do; `UseValidationKeys` and `UseDecryptionKeys` refuse a null key, "A secret
   key is null."; and `ValidateTokenLifeTime` and `ValidateStatusListToken` refuse a maximum lifetime of zero or less,
   naming their own callback.
3. **Empty sets.** `ClaimValueRequirement` throws "No valid value is given." naming `validValues`, and
   `TokenTypeRequirement` "No token type is given." naming `validTokenTypes`, so a requirement built by hand is refused
   too; `ValidateClaim` and `ValidateTokenType` take parameters of the same names.
4. **At start.** The options validator both schemes share adds, after ADR-1659 decision 2's failures, one for each
   negative `MaxAge`, one for each `MaxLifetime` of zero or less, one for each null or empty name in
   `ValidSignatureAlgorithms`, `ValidKeyManagementAlgorithms`, `ValidContentEncryptionAlgorithms` or
   `ValidCompressionAlgorithms`, and one for each other name in them that the registered `IAlgorithmCollection` doesn't
   hold for that list's kind, `none` included (RFC 8725 §3.2), listing the ones it holds for that kind. The `Bearer`
   scheme's validator takes `IAlgorithmCollectionProvider`, as the `DPoP` scheme's does
   ([ADR-1661](1661-a-dpop-proofs-htu-carries-no-userinfo-the-dpop-schemes-proof-algorithms-are-registered-asymmetric-ones-and-a-503-carries-no-challenge.md)
   decision 3); the provider reads no scheme's options.
5. **Algorithms at start only.** `IJwtValidator` still accepts a list that names an algorithm the host doesn't
   register: hosts that register different algorithms may share one list.
6. **Amends.** ADR-1659 decision 1, which leaves `MaxAge` unchecked, and its decision 2, and ADR-1622 decision 4, which
   list what a scheme refuses at start.

## Options considered

- **(a) Leave them to the first token.** Rejected: every token fails as the client's.
- **(b) Leave the checks to the requirement constructors.** Rejected: their exceptions name the constructors'
  parameters, and
  [ADR-1588](1588-the-jwt-validator-refuses-a-negative-clock-skew-as-every-other-validator-in-the-product-does.md)
  decision 3 keeps the maximums out of the data types.
- **(c) Refuse an unregistered algorithm in the validator too.** Rejected, as decision 5 says.
- **(d) Refuse each where it is written.** Chosen.

## Consequences

- A wrong argument throws where the caller wrote it, and a host whose policy no token can pass fails to start with a
  message that names the setting.
- Smell: a builder whose exception names another method's parameter, or a scheme that starts under a policy no token
  can pass.

## References

- ADR-1622 and ADR-1659 (amended), and ADR-1588, ADR-1643 and ADR-1661, linked above
- OpenID Connect Core 1.0 §3.1.2.1 (`max_age`); RFC 8725 §3.2
- [#246](https://github.com/NCodeGroup/Jose/issues/246), [#248](https://github.com/NCodeGroup/Jose/issues/248) and
  [#251](https://github.com/NCodeGroup/Jose/issues/251) (this decision)
