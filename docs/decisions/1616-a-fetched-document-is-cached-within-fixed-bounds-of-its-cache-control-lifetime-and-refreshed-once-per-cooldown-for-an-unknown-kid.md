# 1616. A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an unknown kid

- **Status:** Accepted (amended by 1665, 1676, 1679)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

OpenID Connect Core 1.0 §10.1.1: a signer adds keys to its JWK Set and signals each one by its `kid`, and "the verifier
knows to go back to the jwks_uri location to re-retrieve the keys when it sees an unfamiliar kid value". RFC 9111
§5.2.2.1 (`max-age`), §5.1 (`Age`), §5.3 (`Expires`), §5.2.2.4 (`no-cache`) and §5.2.2.5 (`no-store`) give a response's
freshness, and §4.3.4 freshens it from a 304; RFC 9110 §8.8.3 defines `ETag` and §13.1.2 `If-None-Match`.

Measured on 2026-12-12: Microsoft Entra ID's key set and metadata send `max-age=86400, private`; Google's key set
`max-age=20669` and its metadata `max-age=3600`; Apple's key set `no-store`; GitHub Actions' key set `max-age=3600`;
none of the six answers carried an `ETag`.

Prior art, read on 2026-12-12: Microsoft.IdentityModel's `BaseConfigurationManager` refreshes every 12 hours, at least 5
minutes apart, refreshes on request at most every 5 minutes, and keeps a last known good configuration 1 hour; the
`jose` library (panva, v6.3.1) caches a set 10 minutes and refetches for an unknown key at most 30 seconds after a
fetch;
[identity ADR-1106](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1106-a-clients-jwks-uri-key-set-is-fetched-when-needed-shared-between-callers-and-never-served-stale.md)
caches a client's set 15 minutes, remembers a failure 1 minute, and never serves a client's set stale, so an attacker
who makes it unreachable can't keep a removed key alive.

Project-template
[ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md) decision 4 shares
one fetch between concurrent callers, and decision 5 remembers a failure briefly and allows a stale value within a
configured lifetime; project-template
[ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md) decision 2 never reads a
failed read as absent;
[ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) has a
verifier trust nothing of a set that carries a private key.

## Decision

**Each source keeps its last good document in memory for the lifetime its `Cache-Control` gives, held between a minimum
and a maximum; it refreshes on expiry and, for an unknown `kid`, at most once per cooldown, runs one fetch at a time,
serves its last good document for a bounded time after a failed refresh, and fails closed until its first fetch
succeeds.**

1. **The lifetime.** `max-age` less `Age`; without `max-age`, `Expires` less `Date`; without either, `DefaultLifetime`,
   1 hour. `no-cache`, `no-store` and a lifetime of zero or less give the minimum; `s-maxage`, `private`, `public` and
   `must-revalidate` are ignored. The lifetime is held between `MinimumLifetime`, 5 minutes, and `MaximumLifetime`, 24
   hours.
2. **Revalidation.** A document whose answer carried an `ETag` is refreshed with `If-None-Match`, and a 304 keeps it
   with the 304's lifetime. `Last-Modified` is not used.
3. **An unknown `kid`.** When a token names a `kid` no cached key carries, the source refreshes once, unless a fetch of
   it ended less than `RefreshCooldown`, 30 seconds, before; then it answers with the cached set. A token without a
   `kid` starts no refresh, and an unknown `kid` never refetches metadata.
4. **One fetch per source.** Concurrent callers share one fetch, which runs with `CancellationToken.None` bounded by
   [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)'s
   total timeout; each caller waits with its own token through `WaitAsync`, so a caller that gives up cancels only its
   wait.
5. **A failure is remembered.** No fetch of a source starts within `RefreshCooldown` of the last one's end, whatever its
   outcome; a caller in that time gets the cached document within its stale window, or the remembered failure.
6. **The stale window.** After a failed refresh the last good document answers until its expiry plus `StaleLifetime`, 1
   hour, which zero turns off. A set refused for a private member
   ([ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md))
   ends the window at once and is dropped, since the disclosed key may be in the cached set.
7. **Fail closed.** A source whose first fetch hasn't succeeded throws the failure, never an empty set or document, and
   a failed refresh never reads as a set without keys.
8. **Memory only, no background work.** Each source holds its cache in memory; no distributed or stored copy holds a key
   the host trusts. No timer refreshes a source: the first caller after expiry starts the fetch and waits for it.
9. **Options.** `DiscoveryOptions` holds `DefaultLifetime`, `MinimumLifetime`, `MaximumLifetime`, `RefreshCooldown` and
   `StaleLifetime`; its validator refuses, when the host starts, a minimum that isn't positive, a default outside the
   minimum and maximum, a cooldown that isn't positive or exceeds the minimum, and a negative stale lifetime.

## Options considered

- **(a) A fixed interval, as Microsoft.IdentityModel's 12 hours.** Rejected: the provider's own lifetime, from 1 hour at
  GitHub Actions to 24 hours at Entra ID, is the best sign of how it rotates.
- **(b) `Cache-Control` without bounds.** Rejected: Apple's `no-store` would fetch for every token, and a year-long
  lifetime would trust a removed key for a year.
- **(c) Never serve a stale set, as identity ADR-1106.** Rejected for a provider's set: an outage at expiry would stop
  every token the host validates; the window is an hour, zero turns it off, and a set with a private member is never
  served stale. Identity's set belongs to a client it authenticates.
- **(d) A refresh for every unknown `kid`.** Rejected: a forged `kid` in every token would fetch for every token.
- **(e) Microsoft.IdentityModel's 5-minute cooldown.** Rejected: a rotated key would fail its tokens up to 5 minutes; 30
  seconds holds a source to about two fetches a minute.
- **(f) A background refresh.** Rejected: a timer per source and fetches no request needs; the one wait per lifetime is
  bounded by the total timeout.
- **(g) A bounded `Cache-Control` lifetime, a cooldown for an unknown `kid`, one fetch per source and a bounded stale
  window.** Chosen.

## Consequences

- A rotated key verifies its first token, or its first after a cooldown.
- A removed key stays trusted until the cached set expires, at most `MaximumLifetime`, plus `StaleLifetime` while the
  provider is unreachable.
- A host registers one source per address.
- Smell: a cache shared between sources or written from outside the process, an empty set answered for a failure, or an
  unknown-`kid` refresh without the cooldown.

## References

- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) — a
  set that carries a private key
- [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  — the total timeout a fetch runs under
- [ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md):
  A fetched JWK Set yields only public keys through the projection catalog, and a set with a private member is refused
  — a set refused for a private member
- [project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md) —
  correctness guards fail closed
- [project-template ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md)
  — one shared fetch and a remembered failure
- [identity ADR-1106](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1106-a-clients-jwks-uri-key-set-is-fetched-when-needed-shared-between-callers-and-never-served-stale.md)
  — a client's set, fetched when needed and never served stale
- OpenID Connect Core 1.0 §10.1.1, RFC 9110 §8.8.3 and §13.1.2, RFC 9111 §4.3.4, §5.1, §5.2.2.1, §5.2.2.4, §5.2.2.5 and
  §5.3, Microsoft.IdentityModel `BaseConfigurationManager`, the `jose` library v6.3.1
- [#122](https://github.com/NCodeGroup/Jose/issues/122) (this decision)
