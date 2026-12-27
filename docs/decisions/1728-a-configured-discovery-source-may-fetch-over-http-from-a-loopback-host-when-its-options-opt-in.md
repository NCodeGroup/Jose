# 1728. A configured discovery source may fetch over http from a loopback host when its options opt in

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** NCode Group
- **Amends:** 1615, 1618

## Context

[ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)
decision 1 refuses every address that isn't `https`, with no setting that allows `http`, and its option (d) rejects
`http` behind a development setting, because RFC 8414 and OpenID Connect Discovery 1.0 require `https` and a
development setting reaches production. Its decision 4 lets a source the host configures reach loopback and private
addresses through `AllowPrivateNetwork`.
[ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md)
decisions 1 and 4 make the issuer, and the `jwks_uri` and endpoints a document names, `https` addresses.

A test that serves an OpenID provider in the same process listens on a loopback port, usually over plain `http`:
NCodeGroup/Identity's OpenID client accepts an authority that is `https`, or `http` only on a loopback host, for
that reason (its ADR-1285 decision 5), and keeps a discovery stack of its own while this package can't reach such a
provider.

TLS protects a fetch from an attacker on the network. A request to a loopback address never leaves the host: RFC
8252 §8.3 accepts `http` for a loopback redirect URI because the request never leaves the device, W3C Secure
Contexts treats `http://127.0.0.1`, `http://[::1]` and `http://localhost` as potentially trustworthy origins, and
RFC 6761 §6.3 has `localhost` resolve to a loopback address. Without TLS, another process on the same host that
listens on the port first can answer in the provider's place.

## Decision

**A source the host configures may opt into `http` on a loopback host with `AllowLoopbackHttp`, together with
`AllowPrivateNetwork`; its `http` fetches connect only to a loopback address, and every other source keeps refusing
`http`.**

1. **Opt-in per configured source.** `ProviderMetadataSourceOptions` and `JsonWebKeySetSourceOptions` carry
   `AllowLoopbackHttp`, `false` by default. Only options of addresses the host's configuration names carry it: a
   source the run-time resolver makes
   ([ADR-1727](1727-a-host-gets-the-metadata-source-of-an-issuer-named-at-run-time-from-a-resolver-that-keeps-one-source-per-issuer-and-kind.md))
   and the status list resolver never set it.
2. **A loopback host as written.** With it set, an address may be `http` when its host is `localhost`, a
   `127.0.0.0/8` address or `[::1]`, as `Uri.IsLoopback` reads it, without user information or a fragment; any
   other `http` address is refused with `address_refused`. It covers a provider's issuer and `MetadataAddress`, the
   `jwks_uri` and endpoints its document names, and a key set's `Address`.
3. **With the private network.** The start validator refuses `AllowLoopbackHttp` without `AllowPrivateNetwork`: a
   loopback address is one the floor admits only for the private network (ADR-1615 decision 3), so the fetch goes
   through the `NCode.Jose.Discovery.PrivateNetwork` client.
4. **A loopback connection only.** The connect callback connects a request that isn't `https` only to a loopback
   address of the host it resolved once, an IPv4-mapped address read as the IPv4 address it carries, so a
   `localhost` that resolves elsewhere is refused with `address_refused`. A NAT64 address is never read as loopback,
   since its traffic leaves the host. An `https` request is vetted as before.
5. **The rest stays.** No redirect, the response cap, the content types and the pipeline of ADR-1615 apply to an
   `http` fetch as they do to an `https` one.

This amends ADR-1615 decision 1 and its option (d): one setting admits `http`, and only to the host's own loopback
interface, which a production host's setting can reach no further than its own processes. It amends ADR-1618
decisions 1 and 4: an issuer, and the addresses its document names, may be `http` on a loopback host for a source
that opts in.

## Options considered

- **Keep `https` only, with a development certificate.** Rejected: an in-process test provider then needs a
  certificate every machine and CI runner trusts, and a client that tests that way keeps a discovery stack of its
  own.
- **`http` for any host behind a setting.** Rejected: an attacker on the network could replace the key set, and
  whoever replaces it forges every token the host accepts (RFC 7517 §9.1).
- **Loopback `http` without `AllowPrivateNetwork`.** Rejected: two settings would admit loopback in different
  ways, and the public client's floor refuses loopback addresses.
- **Loopback `http` per configured source, with the private network and a loopback connection (chosen).**

## Consequences

- A test reaches an in-process provider over loopback `http` through the package's own fetch, cache and key import.
- A source that opts in trusts every process of its host that can listen on the port, since no certificate
  authenticates the answer.
- Smell: an `http` address with a host that isn't loopback accepted, an `http` fetch connected to an address that
  isn't loopback, or `AllowLoopbackHttp` on a source a caller names at run time.

## References

- [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  — amended here
- [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one
  requested — amended here
- [ADR-1727](1727-a-host-gets-the-metadata-source-of-an-issuer-named-at-run-time-from-a-resolver-that-keeps-one-source-per-issuer-and-kind.md):
  A host gets the metadata source of an issuer named at run time from a resolver that keeps one source per issuer
  and kind — whose sources never opt in
- RFC 8252 §7.3 and §8.3, RFC 6761 §6.3, RFC 7517 §9.1, RFC 8414 §2 and OpenID Connect Discovery 1.0 §3
- W3C Secure Contexts, "Is origin potentially trustworthy?"
- NCodeGroup/Identity ADR-1285 decision 5: its OpenID client accepts `http` only on a loopback host
- [#569](https://github.com/NCodeGroup/Jose/issues/569) (this decision)
