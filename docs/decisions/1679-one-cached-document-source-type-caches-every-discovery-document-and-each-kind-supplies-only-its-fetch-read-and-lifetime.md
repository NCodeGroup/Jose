# 1679. One cached document source type caches every discovery document, and each kind supplies only its fetch, read and lifetime

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1616

## Context

[ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)
caches a key set and a provider metadata document: a bounded lifetime, revalidation, a refresh for an unknown `kid` once
per cooldown, one fetch per source, a remembered failure, a stale window and a set refused for a private member
dropped at once (decisions 1 to 7).
[ADR-1665](1665-a-jwt-vc-issuer-metadata-document-whose-jwks-lacks-a-tokens-kid-is-fetched-again-at-most-once-per-cooldown.md)
refetches a JWT VC Issuer Metadata document whose `jwks` lacks a `kid`, and
[ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md)
decisions 4 to 6 cache a status list token within its `ttl` and `exp`.
[ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
decisions 6 and 7 record each fetch's span and each lookup's cache result.

The key set, provider metadata and status list token sources of `NCode.Jose.Discovery` each need that same state
machine: a copy, the last failure, the end of the last fetch, the fetch in flight, the lookup that chooses among them
and the telemetry around them. Three copies of it drift, since a fix to one reaches neither other: a JWT VC Issuer
Metadata document's `jwks` is a key set (ADR-1665), yet a refresh that refuses it for a private member is a rule of a
key set source's copy alone.

## Decision

**`CachedDocumentSource<TContent, TValue>`, an internal abstract class of `NCode.Jose.Discovery`, holds the cached
copy, the remembered failure, the cooldown, the one shared fetch, the stale window, the drop for a private key and the
lookup and fetch telemetry of every discovery document; the key set, provider metadata and status list token sources
derive from it and supply only what differs by kind.**

1. **What a kind supplies.** Its fetch, with its media types, client, redirects and size; the read of a body into its
   answer; its refresh cooldown and stale lifetime, from its options; its log messages; and two rules with defaults.
   The copy's times default to ADR-1616 decision 1's HTTP lifetime with `StaleLifetime` past it, and a status list
   token takes them from its `ttl` and `exp` (ADR-1676 decision 4). Whether a fresh answer lacks a `kid` a fetch may
   find defaults to never, and a key set and a document that holds `jwks` answer it (ADR-1616 decision 3, ADR-1665).
2. **The copy.** It holds the answer, its expiry, the end of its stale window and its entity tag, each fixed when the
   copy is stored. A 304 keeps the answer and gives it new times (ADR-1616 decision 2).
3. **The cooldown.** It holds back a fetch for a `kid` a fresh copy lacks and every fetch after a failed one; an
   expired copy is fetched again at once. A key set or metadata copy can't expire within the cooldown, which is at most
   `MinimumLifetime` (ADR-1616 decision 9), and a status list token past its `exp` is fetched again at once (ADR-1676
   decision 5).
4. **A private key ends every copy.** A fetch refused with `private_key_refused` drops the held copy, whatever its
   kind, so no stale answer follows it: ADR-1616 decision 6 holds for a JWT VC Issuer Metadata document whose `jwks`
   carries a private member as for a key set.
5. **One copy per source.** Each source keeps its own copy, and no copy is shared between sources. The status list
   token resolver keeps a source per `uri` and media type within its bound (ADR-1676 decisions 5 and 7).
6. **Telemetry and logs.** The type counts each lookup and records each fetch under its kind's
   `ncode.jose.discovery.document` value (ADR-1637 decisions 6 and 7), and logs through its kind's messages and event
   identifiers, each address without its query.
7. **Amends.** ADR-1616 decision 6, for every document whose fetch is refused for a private key.

## Options considered

- **(a) A copy of the state machine in each source.** Rejected: a fix reaches one kind, as decision 4's rule did.
- **(b) Static helpers each source calls.** Rejected: the copy, the failure and the fetch in flight still live in each
  source, so the locking and its order stay copied.
- **(c) A cache object each source holds, given its fetch and read as delegates.** Rejected: five or more delegates
  per source and a closure for each lookup that names a `kid`, for no reuse beyond these three kinds.
- **(d) One cache every source shares, keyed by address.** Rejected: one source's failure and cooldown would reach
  another, the status list resolver's bound would evict key sets, and ADR-1616 names a cache shared between sources as
  a smell.
- **(e) An abstract type the three sources derive from, each overriding its fetch, read and rules.** Chosen.

## Consequences

- A fix to the cache, its telemetry or its logs reaches every kind of document at once, and the type's own tests drive
  it through a source whose fetches the test declares.
- A new kind of discovery document derives from the type and supplies its fetch and its read.
- Smell: a source that keeps a copy, a failure or a fetch of its own, or a rule of ADR-1616 that holds for one kind of
  document only.

## References

- ADR-1616 (amended), ADR-1637, ADR-1665 and ADR-1676, linked above
- `src/NCode.Jose.Discovery/Caching/CachedDocumentSource.cs`
- [#168](https://github.com/NCodeGroup/Jose/issues/168) (this decision)
