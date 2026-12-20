# 1587. A clock skew widens a time bound only as far as DateTimeOffset's range, and never wraps or throws

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** NCode Group
- **Amends:** 1579, 1586

## Context

A validator widens each time bound it checks by the caller's clock skew, a `TimeSpan`: a start, such as `nbf`, `iat` or
a certificate's not-before, may lie up to the skew after the validation time, and an end, such as `exp` or a key's
expiry, up to the skew before it
([ADR-1586](1586-a-jwt-time-claim-is-checked-within-the-clock-skew-and-a-maximum-lifetime-runs-from-the-earliest-asserted-start.md)
decision 5,
[ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
decision 4). A `TimeSpan` reaches about 29,227 years and a `DateTimeOffset` spans the years 1 to 9999, so a skew near
`TimeSpan.MaxValue` carries a bound past the instants a `DateTimeOffset` holds. Computed directly, a sum of ticks wraps
negative and refuses every token that carries a start as not yet valid, a `DateTimeOffset` result throws
`ArgumentOutOfRangeException`, and an elapsed `TimeSpan` less the skew throws `OverflowException`: a larger skew refuses
what a smaller one accepts, and the JWT and CWT validators disagree on the same claims.

## Decision

**A clock skew widens a bound up to the earliest or the latest instant a `DateTimeOffset` holds and no further: the
bound saturates there, so no skew wraps or throws, and a larger skew never refuses what a smaller one accepts.**

1. **The latest start saturates.** The validation time plus the skew, `t + S`, is `DateTimeOffset.MaxValue` where it
   would pass it. `TokenLifetimeRequirementHandler` and `DefaultCwtValidator` bound `nbf` and `iat` by it (ADR-1586
   decisions 5 and 8), and `CertificateLifetimeRequirementHandler` bounds a signing certificate's not-before by it.
2. **The earliest end saturates.** `t - S` is `DateTimeOffset.MinValue` where it would pass it. `DefaultJwtValidator`
   and `CoseKeyCandidates` judge a key's expiry against it (ADR-1579 decision 4). The lifetime handlers and
   `DefaultCwtValidator` compare an end with it in ticks, where a tick count below `DateTimeOffset.MinValue`'s acts as
   that instant, since no end lies before it.
3. **An elapsed time stays inside `TimeSpan`'s range.** `DefaultSdJwtVerifier` subtracts the skew from a Key Binding
   JWT's age only when the age exceeds the skew, so neither a skew nor a maximum age at the end of the `TimeSpan` range
   overflows.
4. **Inside the range, nothing changes.** A bound inside `DateTimeOffset`'s range is the one ADR-1579 and ADR-1586
   state, and every instant a token, certificate or key carries lies inside that range, so each is decided as exact
   arithmetic would decide it.

## Options considered

- **(a) Unchecked arithmetic.** Rejected: a sum that wraps negative refuses every token that carries `nbf` or `iat`, so
  a larger skew is stricter than a smaller one.
- **(b) Checked arithmetic that throws.** Rejected: a setting, not the token, fails every validation, as `invalid_token`
  from the JWT validator or as an exception elsewhere.
- **(c) A maximum skew refused up front.** Rejected: no maximum follows from RFC 7519 or RFC 8392, and a caller that
  sets `TimeSpan.MaxValue` to turn the time checks off has a clear meaning that saturation keeps.
- **(d) Saturation (chosen).** The bound is the exact one, clipped to the instants a `DateTimeOffset` holds, so each
  validator decides as exact arithmetic would, and the JWT and CWT validators agree.

## Consequences

- A skew of `TimeSpan.MaxValue` accepts every start and end a token, certificate or key carries, which turns those time
  checks off.
- A maximum lifetime still holds under such a skew, from the earliest start the token asserts (ADR-1586 decision 6).
- Smell: `+` or `-` between an instant, or its ticks, and a clock skew without a saturating guard, or an elapsed time
  less a skew computed before it is known to exceed the skew.

## References

- [ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md):
  A key signs and encrypts only in its active window, and verifies and decrypts only in its validity window
  — the key validity window this record amends
- [ADR-1586](1586-a-jwt-time-claim-is-checked-within-the-clock-skew-and-a-maximum-lifetime-runs-from-the-earliest-asserted-start.md):
  A JWT time claim is checked within the clock skew, and a maximum lifetime runs from the earliest asserted start
  — the time-claim bounds this record amends
- `src/NCode.Jwt/Validation/ClockSkewBounds.cs`, `src/NCode.Jwt/Validation/Handlers/TokenLifetimeRequirementHandler.cs`,
  `src/NCode.Jwt/Validation/Handlers/CertificateLifetimeRequirementHandler.cs`,
  `src/NCode.Jwt/Validation/DefaultJwtValidator.cs`, `src/NCode.Jwt.SdJwt/Verification/DefaultSdJwtVerifier.cs`,
  `src/NCode.Cwt/Validation/DefaultCwtValidator.cs`, `src/NCode.Cose/Messages/CoseKeyCandidates.cs`
- [#68](https://github.com/NCodeGroup/Jose/issues/68) (this decision)
