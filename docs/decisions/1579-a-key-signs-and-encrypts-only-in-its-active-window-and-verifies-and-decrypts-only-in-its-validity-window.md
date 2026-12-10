# 1579. A key signs and encrypts only in its active window, and verifies and decrypts only in its validity window

- **Status:** Moved to [NCodeGroup/Secrets ADR-1579](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

A key rolls over by publishing its successor before the successor signs and by keeping its predecessor verifiable
after the predecessor stops signing, so each key's instants say when each role starts and stops. These forces shape
how the key model judges them:

- **Two records carry the instants.** A host's stored record and the runtime key both carry them, and two rules for
  them drift: a key could sign on one host after it retired on another.
- **Several consumers use keys.** The credential selector, the JWT validator and the COSE message reader each choose
  among keys, and a host publishes keys, such as in a JWK set.
- **A rollover has two windows.** A key signs only while it is current, but a token it signed stays valid until the
  key expires, so verifying and publishing last longer than signing.

This record holds decisions 1, 4, 5 and 6 of
[NCodeGroup/identity ADR-1403](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1403-a-stored-secret-has-an-active-window-inside-its-validity-window-honored-on-every-use.md),
as they apply to the key model, the credential selector, the JWT validator and the COSE key candidates, read at
`v0.8.1` on 2026-12-06.

## Decision

**A key has an active window, from its activation to its retirement, inside its validity window, which closes at its
expiry. It signs and encrypts only in its active window, and verifies, decrypts and is published only in its validity
window. `KeyLifecycle` is the one rule that judges both.**

1. **Three optional instants.** `KeyMetadata` carries `ActivatesWhen`, `RetiresWhen` and `ExpiresWhen`, each optional.
   An instant a key does not carry is no bound, so a key built in code without them is always active and never
   expires. A host that stores keys copies its stored instants onto the metadata, so the runtime judges the instants
   the store holds.
2. **One window rule.** `KeyLifecycle` (`NCode.Jose.Secrets.Abstractions`, namespace `NCode.Jose.Secrets.Keys`) is the
   rule. `IsActive(activatesWhen, retiresWhen, expiresWhen, now)` holds when the activation, if any, is at or before
   `now`, and neither the retirement nor the expiry, if any, is. `IsExpired(expiresWhen, now)` holds when the expiry,
   if any, is at or before `now`. `KeyMetadataExtensions.IsActive(now)` and `IsExpired(now)` call it with a key's
   metadata, and a host that judges its stored records calls it with their instants, so a stored key and its runtime
   key never disagree.
3. **The active window is judged where a key is selected.** `DefaultCredentialSelector`, the `ICredentialSelector` of
   `NCode.Jose`, signs and encrypts only with a key whose `IsActive` holds at its `TimeProvider`'s time: a key
   published ahead of its activation, a retired key and an expired key are never selected, whatever algorithm they
   fit. It tries the preferred algorithms in order and, for each, the keys in the caller's order, and takes the first
   key that fits, so a caller that prefers one active key over another orders them itself, and a successor takes over
   as the clock passes its activation, with no coordination between hosts.
4. **The validity window is judged where a key verifies or decrypts.** The JWT validator (`DefaultJwtValidator`)
   never tries a key expired beyond the clock skew of its validation parameters, the tolerance the token's own
   lifetime gets: a token signed by, or encrypted to, such a key is refused, a signed one as a key not found
   (`JwtValidationFailureCodes.KeyNotFound`), while a retired key verifies and decrypts until it expires. The COSE key
   candidates (`CoseKeyCandidates`) skip a key expired beyond the clock skew the same way. A host that publishes keys,
   such as in a JWK set, publishes each key in its validity window, an upcoming and a retired key included, and never
   an expired one.

## Options considered

- **One window from creation to expiry.** Rejected: a successor could not be published before it signs, nor a
  predecessor verify after it stops, so a rollover would refuse valid tokens.
- **Instants required on every key.** Rejected: a key built in code for a test or a single use has none, and an absent
  instant as no bound keeps it working.
- **Each consumer comparing the instants itself.** Rejected: the selector, the validators and a host's store would
  drift, and a key could sign on one host after it retired on another.
- **One window rule over optional instants, judged where a key is selected and where it verifies (chosen).**

## Consequences

- A rollover is data, a successor's activation and its predecessor's retirement, and every host hands over as its
  clock passes the instant.
- A host that gives the selector its own keys orders them, such as latest expiry first.
- A retired key verifies until it expires, and an expired one never does beyond the clock skew.
- Smell: a comparison of `ActivatesWhen`, `RetiresWhen` or `ExpiresWhen` outside `KeyLifecycle`, or a signing path
  that selects a key without `IsActive`.

## References

- [NCodeGroup/identity ADR-1403](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1403-a-stored-secret-has-an-active-window-inside-its-validity-window-honored-on-every-use.md)
  — decisions 1, 4, 5 and 6, split from it
- `src/NCode.Jose.Secrets.Abstractions/Keys/KeyLifecycle.cs` — the rule
- `src/NCode.Jose/Credentials/DefaultCredentialSelector.cs` — the selection
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs` — the expiry
- [#52](https://github.com/NCodeGroup/Jose/issues/52) (this decision)
