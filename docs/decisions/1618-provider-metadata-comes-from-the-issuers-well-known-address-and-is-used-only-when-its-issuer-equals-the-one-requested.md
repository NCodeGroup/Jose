# 1618. Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one requested

- **Status:** Accepted (amended by 1652, 1727 and 1728)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 8414 §3 and §3.1 publish metadata at `/.well-known/` and a suffix, `oauth-authorization-server` by default, inserted
between the issuer's host and path, a terminating `/` removed; §3.2 answers 200 with `application/json`; §3.3 and §6.2
use the data only when its `issuer` is identical to the issuer the address was built from; §4 compares code point for
code point with no normalization; §2 makes the issuer an `https` URL without query or fragment; §2.1 lets a consumer
ignore `signed_metadata`; §5 suggests, for the suffix `openid-configuration`, trying the inserted form before the
appended one.

OpenID Connect Discovery 1.0 §4.1 appends `/.well-known/openid-configuration` to the issuer, a terminating `/` removed;
§4.3 and §7.2 require the `issuer` to be identical to the issuer used as the prefix and to its tokens' `iss`; §5
compares as RFC 8414 §4; §3 makes `jwks_uri` REQUIRED; §2 discovers an issuer by WebFinger.

Measured on 2026-12-12: Google's issuer is `https://accounts.google.com` and its `jwks_uri` is on another host,
`https://www.googleapis.com/oauth2/v3/certs`; Microsoft Entra ID publishes at the appended form,
`https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration`, whose `issuer` is the template
`https://login.microsoftonline.com/{tenantid}/v2.0`.

The stories that build on these records read `issuer`, `jwks_uri`, endpoints and signing algorithms (#124),
introspection (#141), logout (#144), pushed authorization requests and request objects (#145) and DPoP algorithms
(#131); RFC 9449 §5.1 defines `dpop_signing_alg_values_supported` and RFC 9126 §5
`pushed_authorization_request_endpoint`.

## Decision

**An issuer the host configures gives its metadata address by its kind's well-known rule, the document is used only
when its `issuer` equals that issuer code point for code point, its known members are typed, and a token's keys come
only from the configured issuer its `iss` names.**

1. **The issuer is configured.** An absolute `https` URL without query or fragment, checked when the host starts.
   Issuer discovery by WebFinger is not implemented.
2. **The address by kind.** The kind is the well-known suffix, an open string vocabulary
   ([ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)) with the constants `openid-configuration`, the
   default, and `oauth-authorization-server`. For `openid-configuration` the address is the issuer, less one terminating
   `/`, followed by `/.well-known/openid-configuration`; for any other suffix, `/.well-known/` and the suffix go between
   the host and the path, less one terminating `/`, such as `/.well-known/oauth-authorization-server`. A host may set
   `MetadataAddress` instead, and the issuer check still applies. No fallback between forms: one address per issuer and
   one request per fetch.
3. **The issuer check.** The document's `issuer` is a JSON string equal to the configured issuer by ordinal comparison
   of the unescaped strings, with no normalization and no trimming of a `/`; otherwise the document is not used,
   `issuer_mismatch`. A missing or non-string `issuer` is `document_invalid`. A document that names a template, as Entra
   ID's `common` does, fails the check; a host configures each tenant's issuer.
4. **Typed members.** `ProviderMetadata` types:
   - `issuer`;
   - as absolute URLs `jwks_uri`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`,
     `registration_endpoint`, `introspection_endpoint`, `revocation_endpoint`, `end_session_endpoint` and
     `pushed_authorization_request_endpoint`;
   - as string arrays `scopes_supported`, `response_types_supported`, `response_modes_supported`,
     `grant_types_supported`, `subject_types_supported`, `token_endpoint_auth_methods_supported`,
     `token_endpoint_auth_signing_alg_values_supported`, `id_token_signing_alg_values_supported`,
     `request_object_signing_alg_values_supported`, `code_challenge_methods_supported` and
     `dpop_signing_alg_values_supported`.

   A typed member of another JSON type or a non-string array element is `document_invalid`, and a URL member that
   isn't an absolute `https` URL without user information or fragment is `address_refused` (ADR-1615 decision 1); a
   missing member is `null`, with no default inferred. Every member stays readable by name from the document's JSON
   element, and `signed_metadata` is ignored.
5. **Read and kept as a key set is.** Parsed with `AllowDuplicateProperties` `false`, so a second `issuer` can't
   contradict the first; the transport, its response size cap included, is
   [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)'s
   and the cache
   [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)'s,
   without its unknown-`kid` refresh.
6. **Keys by issuer.** The issuer key resolver reads the token's `iss` before its signature is verified, from the
   payload segment of the encoded token that `ToString()` returns, since `JoseToken` exposes the header and not the
   claims, and takes the configured issuer equal to it by ordinal comparison; a token without `iss`, or whose `iss`
   matches no configured issuer, fails with `invalid_issuer` before any request. It answers only with the keys of
   that issuer's `jwks_uri`, so one issuer's key never verifies a token naming another, and the validator's own
   issuer requirement still applies. A document without `jwks_uri` is `document_invalid` for the resolver; when a
   refreshed document names another `jwks_uri`, keys come from the address it names.
7. **The private network.** An issuer's `AllowPrivateNetwork` (ADR-1615 decision 4) covers its document and its
   `jwks_uri`.

## Options considered

- **(a) Compare issuers after normalizing, such as trimming a `/`.** Rejected: RFC 8414 §4 and OpenID Connect Discovery
  1.0 §5 forbid it, and a looser match lets another issuer's document pass.
- **(b) Try both forms, as RFC 8414 §5 suggests.** Rejected: a provider that serves only the appended form, as Entra ID,
  would cost a failed request every fetch, and the host knows its provider's form.
- **(c) Accept a templated issuer, such as `{tenantid}`.** Rejected: the substitution is one provider's convention, and
  both specifications require identical issuers.
- **(d) An untyped document.** Rejected: each story would read the same members its own way.
- **(e) Type every registered member.** Rejected: the IANA registry is long and grows; the rest stay readable by name.
- **(f) Keys from every configured issuer, whatever the token's `iss`.** Rejected: one issuer's key would verify a token
  naming another.
- **(g) A configured issuer, its kind's address, an exact issuer check, typed members and keys chosen by `iss`.**
  Chosen.

## Consequences

- An unconfigured issuer costs no request.
- A provider whose document names a template or another issuer is configured by its exact issuer and, where needed, its
  `MetadataAddress`.
- Smell: an issuer comparison that ignores case or a trailing `/`, a fallback between address forms, or keys gathered
  across issuers.

## References

- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) — vocabularies are open unless provably closed
- [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  — the transport and the private-network setting
- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an
  unknown kid
  — the cache
- `src/NCode.Jose.Abstractions/JoseToken.cs`
- RFC 8414 §2, §2.1, §3, §3.1, §3.2, §3.3, §4, §5 and §6.2, OpenID Connect Discovery 1.0 §2, §3, §4.1, §4.3, §5 and
  §7.2, RFC 9449 §5.1, RFC 9126 §5
- [#122](https://github.com/NCodeGroup/Jose/issues/122) (this decision)
