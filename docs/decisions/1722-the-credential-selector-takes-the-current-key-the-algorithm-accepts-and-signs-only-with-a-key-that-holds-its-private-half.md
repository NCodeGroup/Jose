# 1722. The credential selector takes the current key the algorithm accepts, and signs only with a key that holds its private half

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** NCode Group
- **Amends:** [NCodeGroup/Secrets ADR-1579](https://github.com/NCodeGroup/Secrets/blob/v1.15.0/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)

## Context

`DefaultCredentialSelector` chooses the key and algorithm that sign a JWS and encrypt a JWE's content key. It walks
the caller's preferred algorithms in order and, for each, the keys in their active window that match the expected
use and the algorithm. NCodeGroup/Secrets ADR-1579 decision 3 has it take the first such key the algorithm accepts,
in the order the caller gives the keys, not the one that activated last.

NCode.Secrets 1.15.0
([NCodeGroup/Secrets ADR-1595](https://github.com/NCodeGroup/Secrets/blob/v1.15.0/docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md)
decision 3) defines a collection's current key: of the keys that match a `SecretKeyCriteria` and are in their
active window, the one whose `ActivatesWhen` is latest, where a key without one counts as the earliest and a tie
goes to the first in the sequence. `SecretKeyCollectionExtensions.TryGetCurrent` returns it. That record rejects
the first active match as the current key: it hands over only when the caller orders the keys by activation, and
`DefaultSecretKeyCollection` orders them by expiry, so two hosts holding the same keys in different orders sign
with different keys. It names a signing path that chooses among active keys by order alone as the smell of that
choice, and shows a signer asking for the current key with `RequirePrivateKey = true`.

`TryGetCurrent` checks the criteria and the active window, not whether an algorithm accepts the key's curve or
size, which `KeyedAlgorithm.IsKeyCompatible` checks (ADR-1720).

## Decision

**For each preferred algorithm in order, the credential selector takes the current key of the active keys that
match the criteria and that the algorithm accepts, and it signs only with a key that holds its private half.**

1. **Algorithm preference first.** The selector tries the caller's preferred algorithms in order and stops at the
   first one with a key; a key that activated later never outranks a more preferred algorithm.
2. **The current key of the keys the algorithm accepts.** For an algorithm, the selector filters the active keys
   that match `SecretKeyCriteria { Use, Algorithm }` to those `IsKeyCompatible` accepts, keeping their order, and
   takes `TryGetCurrent` of them: the key that activated last. Keys that activated at the same instant, and keys
   without an `ActivatesWhen`, go in the candidates' order. The rule is NCode.Secrets'; the selector holds no copy
   of it.
3. **A signing key holds its private half.** Signing criteria set `RequirePrivateKey = true`, so a public-only key,
   such as another issuer's key held to verify its tokens, never signs. Encryption criteria don't, since a key
   management algorithm encrypts to the recipient's public key.

This record amends NCodeGroup/Secrets ADR-1579 decision 3, which takes the first active key in the candidates'
order.

## Options considered

- **The first active key in the candidates' order.** Rejected: the key that signs depends on the order the host
  builds its collection in, so a successor takes over only where the caller sorts by activation, and hosts that
  hold the same keys can disagree; ADR-1595 rejects it for the same reason.
- **The current key of every active match, then the compatibility check.** Rejected: the key that activated last
  can be on a curve or size the algorithm refuses, and the selector would then find no key for an algorithm that
  has one it accepts.
- **The key that activated last across every preferred algorithm.** Rejected: the caller's algorithm preference is
  policy, such as preferring ES256 over RS256, and a key's activation instant doesn't override it.
- **An option that turns the current key on.** Rejected: two rules for one choice, where the default keeps the
  smell ADR-1595 names.

## Consequences

- A successor key takes over as the clock passes its `ActivatesWhen`, whatever order the host gives the keys in,
  and every host holding the same keys signs with the same one.
- Where two active keys of one algorithm overlap, the selector signs with the one that activated last; a caller
  that wants an older key to keep signing gives it a `RetiresWhen` instead.
- A public-only key never signs; the selector passes over it.
- The change is a security fix under [ADR-1703](1703-a-security-fix-ships-as-a-patch-of-the-current-majors-latest-minor-and-of-the-previous-majors-for-180-days-after-the-next-major.md):
  it makes the key that signs the same on every host and keeps a key another issuer owns from signing, and it adds
  no public member and changes no public signature, so it ships as the next patch version.
- A host that needs an older key to keep signing after its successor activates says so only through the keys'
  lifecycle instants, such as a `RetiresWhen` on the older key.

## References

- [NCodeGroup/Secrets ADR-1579](https://github.com/NCodeGroup/Secrets/blob/v1.15.0/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
  decision 3, which this record amends.
- [NCodeGroup/Secrets ADR-1595](https://github.com/NCodeGroup/Secrets/blob/v1.15.0/docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md)
  decision 3.
- [ADR-1720](1720-an-algorithm-checks-its-key-through-the-algorithm-contract-and-the-packages-hold-no-copy-of-a-key-model-helper.md):
  An algorithm checks its key through the algorithm contract, and the packages hold no copy of a key-model helper.
- `src/NCode.Jose/Credentials/DefaultCredentialSelector.cs`.
- [#546](https://github.com/NCodeGroup/Jose/issues/546).
