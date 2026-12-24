# 1716. A replay cache and a DPoP nonce service keep a separate state for each partition a caller names

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1628, 1629, 1631

## Context

A host that serves several tenants, such as an identity server with one issuer per tenant, validates DPoP proofs and
replay-checked tokens for each of them. ADR-1628 gives `IReplayCache` one key space and ADR-1631 gives
`IDPoPNonceService` one nonce, so a nonce issued for one tenant passes for another, and a proof one tenant accepted
is refused by the next as a replay. The host can't name the tenant a check is for.

## Decision

**A caller names a partition, and the replay cache and the nonce service keep a separate state for each; the empty
partition is the one the members without a partition use.**

1. **The replay cache.** `IReplayCache` gains `TryAddAsync(partition, key, expiresAt, cancellationToken)`, a default
   interface member that adds, to the unpartitioned cache, `partition:` then the base64url UTF-8 of the partition, a
   colon and the key, so two partitions never share a key. The empty partition adds the key as it is, so it shares
   the entries of `TryAddAsync(key, …)`. A `null` partition throws `ArgumentNullException`. The composition is a
   private member: package validation refuses a new public static member on a published interface.
2. **The nonce service.** `IDPoPNonceService` gains `IssueNonceAsync(partition, cancellationToken)` and
   `ValidateNonceAsync(partition, nonce, cancellationToken)`. Their default members serve the empty partition with
   the members without one, and throw `NotSupportedException` for any other, so a service of a host's own refuses a
   partition it doesn't keep instead of sharing one nonce. `MemoryDPoPNonceService` keeps a nonce for each
   partition it is asked about, rotated as ADR-1631 says.
3. **The callers.** `DPoPRequestValidationParameters.Partition` names the partition the DPoP request validator
   checks the nonce and records the proof in. `ValidateTokenReplay(partition)` adds a `TokenReplayRequirement` whose
   `Partition` the handler records the token in. A `null` `Partition` is the empty one.
4. **The confirmation thumbprint.** `GetConfirmationJwkThumbprint()`, an extension member of a payload
   `JsonElement` in `NCode.Jwt.Claims`, reads `cnf.jkt`, which a DPoP-bound token's validation compares to the
   proof's key thumbprint, in place of the authentication handlers' internal reader.

## Options considered

- **A partition argument with default members (chosen).** An existing cache or nonce service keeps working for the
  empty partition, and one that doesn't keep partitions fails loudly for another.
- **A replay cache or nonce service registered per tenant.** The host builds a container, or a keyed service, for
  each tenant, and the validator has no way to name which one a request uses.
- **A prefix the caller adds to the key.** It mixes the tenant into keys the validator builds, and the nonce
  service has no key to prefix.

## Consequences

- A distributed replay cache that implements only the unpartitioned member stores partitioned keys under their
  composite key, so it needs no change.
- A nonce service of a host's own needs the partitioned members to serve a non-empty partition.
- The key space of the in-memory cache is shared, so its bound counts the entries of every partition.

## References

- [ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md),
  [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md)
  and
  [ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md),
  which this record amends.
- RFC 9449 §8, §9 and §11.1; RFC 7800 §3.1.
- [#512](https://github.com/NCodeGroup/Jose/issues/512).
