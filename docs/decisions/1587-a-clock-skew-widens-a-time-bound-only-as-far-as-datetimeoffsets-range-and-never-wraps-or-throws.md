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
