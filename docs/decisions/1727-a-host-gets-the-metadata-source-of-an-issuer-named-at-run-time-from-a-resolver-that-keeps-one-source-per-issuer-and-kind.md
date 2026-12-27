# 1727. A host gets the metadata source of an issuer named at run time from a resolver that keeps one source per issuer and kind

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** NCode Group
- **Amends:** 1618

## Context

[ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md)
decision 1 configures each issuer when the host starts: `AddProviderMetadataSource(name, …)` binds
`ProviderMetadataSourceOptions` under a name, validates them at start, and registers a keyed source, and the factory
behind the key set sources is internal. A relying party whose issuers are known only at run time, such as an OpenID
client that takes its authority from each call's registration and gains issuers on a configuration reload, can't
use the package's fetch, cache and key import for them, and keeps a discovery stack of its own.

[ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)
decision 4 lets only options of addresses the host's configuration names reach the private network: an address a
caller passes at run time goes through the public floor.
[ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md)
keeps one source per status list address, made on first use, within a limit the host sets.

## Decision

**`AddProviderMetadataSourceResolver()` registers an `IProviderMetadataSourceResolver` whose `GetSource(issuer,
kind)` gives one provider metadata source per issuer and kind, made on first use with every rule of a registered
source, over the public floor, and kept within `MaxSources`.**

1. **Opt-in.** `AddProviderMetadataSourceResolver` extends the builder `AddDiscoveryLibrary()` returns, registers
   the singleton `IProviderMetadataSourceResolver` unless one is registered, and validates
   `ProviderMetadataSourceResolverOptions` when the host starts.
2. **One source per issuer and kind.** The issuer and the kind are compared ordinally. The first `GetSource` for a
   pair makes a provider metadata source with that issuer and kind and the kind's well-known address, and each
   later one returns it while it is kept. The source fetches, caches, refreshes and serves a stale copy as a
   registered source does
   ([ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)),
   uses the document only when its `issuer` equals the one named (ADR-1618 decision 3), and gives the keys of the
   key set its `jwks_uri` names (ADR-1618 decision 6).
3. **The issuer is checked before its source is made.** An issuer that isn't an absolute `https` address without
   user information, a query or a fragment, or that is longer than 2048 characters, fails `GetSource` with a
   `DiscoveryException` whose code is `address_refused` and whose message never holds the issuer, and a kind that
   isn't one path segment of ASCII letters, digits, `-`, `.` and `_` with an `ArgumentException`; neither makes a
   request. A later call for a kept source finds it by one lookup, without checking it again, and the length
   bound keeps each kept source's key small.
4. **The public floor.** A resolver's source never reaches the private network or loopback `http`
   ([ADR-1728](1728-a-configured-discovery-source-may-fetch-over-http-from-a-loopback-host-when-its-options-opt-in.md)),
   and takes no `MetadataAddress`: those are settings of a source the host's configuration names, as ADR-1615
   decision 4 asks.
5. **Bounded memory.** At most `MaxSources` sources, 1 024 by default and at least 1, validated at start; past
   that, the sources whose copy can no longer answer go first, then the one whose copy stops answering soonest, as
   ADR-1676 decision 7 drops status list sources.
6. **The caller names an issuer it trusts.** A source's keys verify the tokens that name its issuer, so a caller
   passes `GetSource` an issuer of its own configuration, never one a token names, and passes the source to
   `UseProviderMetadataSources` as a registered one.

This amends ADR-1618 decision 1: an issuer is configured when the host starts or named by the host's code at run
time through the resolver, and is checked when it is named.

## Options considered

- **Make the key set source factory public.** Rejected: it gives keys from an address, without the metadata or the
  issuer check of ADR-1618.
- **Register named sources on each configuration reload.** Rejected: keyed services are fixed when the provider is
  built.
- **A metadata source that takes the issuer on each call.** Rejected: it changes `IProviderMetadataSource`, which
  the validator and every caller use with a fixed issuer.
- **A resolver of one source per issuer and kind, bounded (chosen).**

## Consequences

- An issuer named at run time costs one source, which holds at most one metadata document and one key set, each
  within `MaxResponseSizeBytes`.
- An issuer named at run time can't reach the host's private network or loopback `http`; a provider there is
  registered by name.
- Smell: an issuer read from a token passed to `GetSource`, or a resolver's source that sets `AllowPrivateNetwork`.

## References

- [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  — the public floor of an address named at run time
- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for
  an unknown kid — the cache
- [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one
  requested — amended here
- [ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md):
  NCode.Jose.Discovery ships an HTTP status list token resolver that follows a bounded number of redirects and
  caches each token within its ttl and exp — the bounded resolver this one follows
- [ADR-1728](1728-a-configured-discovery-source-may-fetch-over-http-from-a-loopback-host-when-its-options-opt-in.md):
  A configured discovery source may fetch over http from a loopback host when its options opt in
- [#568](https://github.com/NCodeGroup/Jose/issues/568) (this decision)
