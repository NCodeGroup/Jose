# 1676. NCode.Jose.Discovery ships an HTTP status list token resolver that follows a bounded number of redirects and caches each token within its ttl and exp

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1615, 1616, 1637, 1651

## Context

[ADR-1651](1651-a-tokens-status-is-read-through-a-resolver-the-caller-supplies-and-a-status-list-counts-only-when-its-token-verifies-and-its-sub-equals-the-uri.md)
decision 2 has each host write its `IStatusListTokenResolver`; its option (a) leaves room for one in
`NCode.Jose.Discovery`. Draft 21 of the Token Status List §8.1 gets a list token by a GET with `Accept` naming its
media type; §8.2 says a client SHOULD follow a 3xx and MUST put `exp` and `ttl` before HTTP caching headers; §11.5
asks clients to bound them; §13.7 caches a list for `ttl` after each fetch and never relies on it past `exp`; §12.2
lets an issuer give each token a list of its own.
[ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)
refuses every redirect and keeps an address a token supplies on the public floor (decision 4);
[ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)
caches by `Cache-Control`. A list counts only once its token verifies (ADR-1651 decision 3), and one that can't be
fetched is `status_list_unavailable`, a 503
([ADR-1663](1663-a-status-list-outage-is-answered-with-503-by-the-bearer-and-dpop-schemes.md)).

## Decision

**`AddStatusListTokenResolver()` registers an `IStatusListTokenResolver` that fetches each list token over the
discovery transport, follows at most `MaxRedirects` redirects to vetted addresses, and keeps the token's bytes for
its `ttl`, never past its `exp`, within bounds the host sets; every read still verifies the bytes.**

1. **Opt-in.** `AddStatusListTokenResolver` extends the builder `AddDiscoveryLibrary()` returns, registers the
   singleton `IStatusListTokenResolver` unless one is registered, and validates `StatusListTokenResolverOptions`
   at start. The caller still passes a resolver to `ValidateTokenStatus` or `CwtTokenStatusCheck`.
2. **The transport.** A GET with `Accept` naming the media type, through the named client
   `NCode.Jose.Discovery.StatusList`, with ADR-1615's pipeline and public floor; a host whose lists live on its
   private network replaces that client's primary handler and owns its policy. The answer must have the media type
   asked for and at most `MaxResponseSizeBytes`, 2 097 152 by default, room for a base64url list that decompresses to
   1 MiB; an empty body is `document_invalid`.
3. **Redirects.** A 301, 302, 303, 307 or 308 is followed at most `MaxRedirects` times, 3 by default and 0 to 10,
   to an absolute `https` address without user information or a fragment, else `redirect_refused`; the connect
   callback vets every hop. Key set and metadata fetches still follow none.
4. **Freshness.** A token is fresh for its `ttl`; without one, until its `exp`; without either, for the HTTP lifetime
   of ADR-1616 decision 1; held between `MinimumLifetime`, 1 minute, and `MaximumLifetime`, 1 hour, and never past
   `exp`. The claims are read unverified, only to bound the cache: a forged value moves the next fetch within those
   bounds and never makes a list count. Unreadable claims give `MinimumLifetime`; a 304 keeps the bytes; a token
   already past its `exp` when it arrives is `document_invalid`.
5. **One fetch, a remembered failure.** One entry per `uri` and media type, compared ordinally, shares one fetch, and
   none starts within `RefreshCooldown`, 30 seconds, of a failed one's end; a copy that passes its `exp` is fetched
   again at once.
6. **No stale list by default.** `StaleLifetime` is zero, so blocking the provider can't keep a revoked token alive;
   a host that sets it gets the last good token that long after its freshness ends, never past its `exp`.
7. **Bounded memory.** At most `MaxCachedTokens` entries, 1 024 by default; past that, entries that can no longer
   answer go first, then the one whose answer ends soonest.
8. **Telemetry and failures.** Fetches and lookups are recorded under `ncode.jose.discovery.document` `status_list`,
   with no `uri`; each failure is a `DiscoveryException` with a code of `DiscoveryFailureCodes`.
9. **Amends.** ADR-1615 decision 2, ADR-1616 decision 1, ADR-1637 decision 7 and ADR-1651 decision 2, for status
   lists.

## Options considered

- **(a) Each host writes its own.** Rejected: each repeats the transport, the address floor and the cache.
- **(b) Follow no redirect.** Rejected: §8.2 asks clients to follow one, as a CDN needs; the signature and the
  `sub` check keep a redirected list from counting for another.
- **(c) Cache by HTTP headers alone.** Rejected: §8.2 puts `exp` and `ttl` first.
- **(d) Cache the verified `StatusListToken`.** Rejected: a read depends on the caller's parameters.
- **(e) An `AllowPrivateNetwork` option.** Rejected: the address comes from a token.
- **(f) An opt-in resolver over the discovery transport with a ttl and exp cache.** Chosen.

## Consequences

- Each check still verifies the list it gets: the cache saves the fetch, not the read.
- Smell: a cache entry kept past `exp`, or a `uri` in a span.

## References

- [draft-ietf-oauth-status-list-21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html), read on
  2026-12-14
- ADR-1615, ADR-1616 and ADR-1651 (amended), and ADR-1663, linked above;
  [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
  (amended)
- [#225](https://github.com/NCodeGroup/Jose/issues/225) (this decision)
