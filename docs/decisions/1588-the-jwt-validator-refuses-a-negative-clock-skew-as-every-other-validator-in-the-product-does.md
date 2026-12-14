# 1588. The JWT validator refuses a negative clock skew, as every other validator in the product does

- **Status:** Accepted (amended by 1659)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

A clock skew widens each time bound a validator checks
([ADR-1586](1586-a-jwt-time-claim-is-checked-within-the-clock-skew-and-a-maximum-lifetime-runs-from-the-earliest-asserted-start.md)
decision 5,
[ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
decision 4,
[ADR-1587](1587-a-clock-skew-widens-a-time-bound-only-as-far-as-datetimeoffsets-range-and-never-wraps-or-throws.md)).
A negative skew narrows them instead: it refuses a token that is valid at the validation time, and `TimeSpan.MinValue`
overflows the earliest end, the validation time less the skew. `DefaultCwtValidator`, `DefaultCoseSerializer` and
`DefaultSdJwtVerifier` refuse a negative skew with an `ArgumentException` before they read a message. The JWT validator
reads a skew from `JwtValidationParameters.ClockSkew`, which bounds the key filter, and from each
`TokenLifetimeRequirement` and `CertificateLifetimeRequirement`, which capture that skew when added or take one a caller
gives them directly.

## Decision

**`DefaultJwtValidator.ValidateAsync` throws `ArgumentException`, "The clock skew must not be negative.", naming
`parameters`, before it reads the token, when the parameters' `ClockSkew`, or the `ClockSkew` of a
`TokenLifetimeRequirement` or `CertificateLifetimeRequirement` among their requirements, is negative.**

1. **A misconfiguration throws; a token fails.** A negative skew is the caller's error, not the token's, so it is thrown
   as the other validators throw their parameter errors, and never reported as a failed validation result.
2. **Every skew the validator reads is checked.** The parameters' skew bounds the key filter and each lifetime
   requirement carries its own, so a requirement built directly with a negative skew is refused as the parameters' skew
   is.
3. **The parameter types stay data-only.** `JwtValidationParameters`, `TokenLifetimeRequirement` and
   `CertificateLifetimeRequirement` carry no validation logic, as `JwtValidationParameters` states; the validator that
   reads them checks them.
4. **A zero skew is allowed**, as everywhere else in the product: each bound is compared with the validation time
   exactly.

## Options considered

- **(a) Accept a negative skew.** Rejected: it refuses valid tokens, `TimeSpan.MinValue` overflows a bound, and the JWT
  and CWT validators disagree on the same settings.
- **(b) Refuse it in the property setter and the record constructors.** Rejected: the parameter types are data-only, and
  a positional record refuses a value only with a check in both its constructor and its `init` accessor.
- **(c) Report it as a failed validation result.** Rejected: a setting, not the token, fails, and every other validator
  in the product throws for its parameters.
- **(d) Throw from `ValidateAsync` (chosen).** The caller learns of the error at its first validation, with the rule
  named, as with the CWT validator.

## Consequences

- A caller that sets a negative skew gets an `ArgumentException` from `ValidateAsync`, whatever the token.
- Smell: a validator that reads a clock skew it hasn't checked for a negative value.

## References

- [ADR-1587](1587-a-clock-skew-widens-a-time-bound-only-as-far-as-datetimeoffsets-range-and-never-wraps-or-throws.md) —
  how far a clock skew widens a bound
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs`, `src/NCode.Cwt/Validation/DefaultCwtValidator.cs`,
  `src/NCode.Jwt.SdJwt/Verification/DefaultSdJwtVerifier.cs`
- [#68](https://github.com/NCodeGroup/Jose/issues/68) (this decision)
