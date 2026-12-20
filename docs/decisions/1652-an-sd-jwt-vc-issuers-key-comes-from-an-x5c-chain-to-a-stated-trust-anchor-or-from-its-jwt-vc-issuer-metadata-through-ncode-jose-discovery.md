# 1652. An SD-JWT VC issuer's key comes from an x5c chain to a stated trust anchor or from its JWT VC Issuer Metadata through NCode.Jose.Discovery

- **Status:** Accepted (amended by 1664, 1677)
- **Date:** 2026-12-13
- **Deciders:** NCode Group
- **Amends:** 1618

## Context

Draft 28 of SD-JWT VC
([ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md))
has a verifier find and validate the issuer's key by a mechanism its policy permits for that issuer, and refuse the
credential when it can't (§2.5). It defines two:

- **JWT VC Issuer Metadata** (§4), for an `iss` that is an HTTPS URL: a GET of the address that inserts
  `/.well-known/jwt-vc-issuer` between the host and the path of `iss`, less a terminating `/`, answered with
  `application/json`. The document's `issuer` must be identical to `iss`, else it is not used (§4.3), and it holds
  exactly one of `jwks_uri` and `jwks`, a JWK Set by value (§4.2). Every retrieval is HTTPS, time and size bound, may
  refuse redirects, and is refused for an address that isn't globally reachable (§3, §7.1).
- **An `x5c` header** (RFC 7515 §4.1.6): the end-entity certificate's key, with the chain validated against a trust
  anchor that policy permits for the issuer, a certificate in `x5c` being no anchor by being there. The issuer is the
  end-entity certificate's subject; `iss` isn't authenticated by this mechanism, and a verifier may refuse an `iss`
  not bound to the certificate, such as through a Subject Alternative Name.

The verifier's policy, not the credential, picks the mechanism. `NCode.Jose.Discovery` puts an issuer's well-known
suffix, an open vocabulary, between the host and the path for any kind but `openid-configuration` (ADR-1618 decision
2), uses a document only when its `issuer` equals the configured one (decision 3), and takes a token's keys from the
`jwks_uri` of the configured issuer its `iss` names (decision 6), through `UseProviderMetadataSources`. Its transport
refuses redirects and unvetted addresses (ADR-1615), its cache follows `Cache-Control` (ADR-1616), and it screens a
key set (ADR-1617). The SD-JWT verifier takes the issuer-signed JWT's `JwtValidationParameters` (ADR-1405 decision
3). The JWT validator reads no `x5c` header.

## Decision

**An SD-JWT VC's issuer key comes from one of draft 28's two mechanisms, which the caller picks for each verification
by the key resolution it sets on the issuer-signed JWT's parameters: JWT VC Issuer Metadata, through a provider
metadata source of `NCode.Jose.Discovery` of the kind `jwt-vc-issuer`, or an `x5c` chain that a resolver of
`NCode.Jwt.SdJwt` validates to a trust anchor the caller names; `NCode.Jwt.SdJwt` references no discovery package.**

1. **The metadata kind.** `ProviderMetadataKinds.JwtVcIssuer` is `jwt-vc-issuer`. A host adds a provider metadata
   source of that kind for each issuer it trusts and binds them with `UseProviderMetadataSources`. ADR-1618 decision
   2's address rule gives §4's address, decision 3's check is §4.3's, ADR-1615 meets §3 and §7.1, and ADR-1616 caches
   as §3 asks. Only a configured issuer's keys verify a credential: the configured set is the policy §2.5 asks for.
2. **Amends ADR-1618 decision 6.** For a document of the kind `jwt-vc-issuer`, the issuer key resolver takes the keys
   from `jwks` when the document holds it, a JWK Set screened and imported as ADR-1617 says of a fetched set and kept
   with its document, and from `jwks_uri` otherwise; a document that holds both or neither is `document_invalid`
   (§4.2). Every other kind keeps decision 6.
3. **The `x5c` resolver.** `NCode.Jwt.SdJwt` adds a key resolver that the caller sets on the issuer-signed JWT's
   parameters with the trust anchors it accepts, which may not be empty and are refused before the token is read. It
   reads the protected header's `x5c`, builds the chain with `X509ChainTrustMode.CustomRootTrust` over those anchors
   alone, never the platform's store, and with the revocation mode the caller states, `NoCheck` by default, and
   answers the end-entity certificate's key alone. A credential without `x5c` is `key_not_found`, and a chain that
   doesn't build is `invalid_certificate`.
4. **`iss` under `x5c`.** The issuer is the end-entity certificate's subject, which the verification result exposes.
   A credential's `iss`, when present, must equal a URI Subject Alternative Name of that certificate ordinally, else
   `invalid_issuer`, the binding §2.5 lets a verifier require.
5. **One mechanism per verification.** The parameters carry one key resolution, so a verifier that accepts both
   mechanisms picks the parameters for each credential by its own policy, such as by issuer; neither falls back to the
   other, and an `x5c` in a credential verified by metadata supplies no key.
6. **No dependency on discovery.** `NCode.Jwt.SdJwt` references neither `NCode.Jose.Discovery` nor its abstractions:
   both mechanisms bind through `JwtValidationParameters`, which it takes already, and a host that uses metadata
   references `NCode.Jose.Discovery` itself.

## Options considered

- **(a) A metadata fetcher in `NCode.Jwt.SdJwt`.** Rejected: ADR-1614 decision 7 keeps HTTP out of it, and a second
  transport, address floor and cache would drift.
- **(b) A source type of its own in `NCode.Jose.Discovery`.** Rejected: the provider metadata source already serves
  an `issuer`, a `jwks_uri` and an address by suffix; only `jwks` differs.
- **(c) `NCode.Jwt.SdJwt` referencing `NCode.Jose.Discovery.Abstractions`.** Rejected: the verifier needs only the
  key resolution its JWT parameters carry.
- **(d) Discovering an unconfigured issuer from the credential's `iss`.** Rejected: §7.1 treats the address as
  untrusted input, §2.5 asks for a mechanism policy permits, and ADR-1618 decision 1 configures each issuer.
- **(e) The platform's trust store for `x5c`.** Rejected: §2.5 asks for an anchor policy permits for the issuer, and
  a public web anchor permits any web site.
- **(f) Online revocation of the chain by default.** Rejected: it fetches from addresses the certificate names, from
  a package that makes no network call, and the credential's own revocation is its status list (ADR-1651); a host that
  needs the certificate's states it.
- **(g) The two mechanisms, each bound through the JWT parameters.** Chosen.

## Consequences

- #147 adds `ProviderMetadataKinds.JwtVcIssuer`, the reading of `jwks` and the `x5c` resolver, tested with a fake
  metadata document and a test certificate authority; ADR-1618 changes for that kind alone.
- Smell: `NCode.Jwt.SdJwt` referencing a discovery package, a key taken from `x5c` with no anchor the caller named, or
  an issuer's metadata fetched for an issuer no host configured.

## References

- [draft-ietf-oauth-sd-jwt-vc-28](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.html), read on
  2026-12-13, and [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515)
- [ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md):
  Selective Disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator
  — the verifier's JWT parameters
- [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  and
  [ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md)
  — the discovery transport and its key sets
- [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one requested
  — provider metadata, which this record amends
- `src/NCode.Jose.Discovery.Abstractions/ProviderMetadataKinds.cs` and
  `src/NCode.Jwt.Abstractions/Validation/JwtValidationDelegates.cs`
- [#146](https://github.com/NCodeGroup/Jose/issues/146) (this decision)
