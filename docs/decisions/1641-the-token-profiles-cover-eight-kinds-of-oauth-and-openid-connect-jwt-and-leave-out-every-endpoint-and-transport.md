# 1641. The token profiles cover eight kinds of OAuth and OpenID Connect JWT and leave out every endpoint and transport

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

OAuth 2.0 and OpenID Connect define several kinds of JWT, each with its own `typ`, required claims and validation
steps. A caller of `IJwtValidator` that consumes one states each rule itself
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)),
and the less common rules, such as `azp`, `nonce`, `at_hash` and `c_hash`, are the ones it gets wrong or leaves out. A
token profile states the rules of one kind of JWT once.

The specifications, read on 2026-12-13:

- RFC 9068 (JWT access tokens): the header and claims of §2 and the resource server's validation of §4.
- RFC 9701 (JWT introspection responses): the JWT of §5, with `iss`, `aud`, `iat` and a `token_introspection` object.
- OpenID Connect Core 1.0 incorporating errata set 2: ID token validation in §3.1.3.7, `at_hash` in §3.2.2.9 and
  `c_hash` in §3.3.2.10. §3.1.3.7 rejects an ID token that holds an audience the client doesn't trust, and checks
  `azp` only where an extension uses it, against the client's `client_id`.
- RFC 7523 §2.2 and §3 (JWT client authentication) and OpenID Connect Core §9 (`private_key_jwt` and
  `client_secret_jwt`). RFC 10070 (November 2026) updates RFC 7523: a client authentication JWT's `aud` is the
  authorization server's issuer identifier as its sole value, and the server rejects any other. It answers the
  audience injection the OpenID Foundation disclosed on 2025-01-24 (CVE-2025-27370), which §9's advice that `aud`
  SHOULD be the token endpoint URL leaves open.
- RFC 8417 (security event tokens), with RFC 9493's `sub_id`, and OpenID Connect Back-Channel Logout 1.0
  incorporating errata set 1, whose §2.4 defines the logout token and §2.6 validates it.
- RFC 9101 (JWT-secured authorization requests): the request object of §4 and its validation in §6, signed or signed
  and encrypted.
- JWT Secured Authorization Response Mode for OAuth 2.0 (JARM) incorporating errata set 1, OpenID Final of 17 August
  2025: the response JWT of §2.1 and the client's processing in §2.4.

DPoP proofs have services of their own
([ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md),
[ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)),
and Selective Disclosure JWTs a package of their own
([ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md)).

## Decision

**The token profiles cover the token rules of eight kinds of JWT: they issue and validate each kind but the ID token,
which they only validate, and leave every endpoint, transport, grant and protocol error response to the caller.**

1. **The profiles.**

   | Profile | Specification | Issues | Validates |
   | --- | --- | --- | --- |
   | JWT access token | RFC 9068 | yes | yes |
   | JWT introspection response | RFC 9701 §5 | yes | yes |
   | ID token | OpenID Connect Core §3.1.3.7, §3.2.2.9 and §3.3.2.10 | no | yes |
   | Client assertion | RFC 7523 §2.2 and §3 as RFC 10070 updates them, and OpenID Connect Core §9 | yes | yes |
   | Security event token | RFC 8417, with RFC 9493's `sub_id` | yes | yes |
   | Logout token | OpenID Connect Back-Channel Logout 1.0 §2.4 and §2.6 | yes | yes |
   | Request object | RFC 9101 §4 and §6 | yes | yes |
   | Authorization response | JARM §2.1 and §2.4 | yes | yes |

2. **A client assertion's audience.** A client assertion's `aud` is the authorization server's issuer identifier as
   its sole value, as RFC 10070 says: the profile writes it, and refuses an assertion whose `aud` holds any other
   value, the token endpoint URL included.
3. **An ID token's audience.** An ID token's `aud` holds the caller's client identifier, and each other value in it
   is one the caller names as trusted, or the token is refused; `azp`, when present, equals the client identifier.
   This is §3.1.3.7 of errata set 2, which requires no `azp` of a token with several audiences.
4. **Left out.** Calls to the token, introspection, authorization and back-channel logout endpoints; the JWT bearer
   authorization grant of RFC 7523 §2.1; pushed authorization requests (RFC 9126) and fetching a `request_uri`; SET
   delivery (RFC 8935 and RFC 8936) and the event payloads that profiles of SETs define; issuing ID tokens; UserInfo
   responses as JWTs; front-channel logout and session management; and each protocol's error response, which the
   caller builds from the failure code.

## Options considered

- **(a) Only the kinds of JWT that the RFCs define.** Rejected: an identity provider and its clients also exchange ID
  tokens, logout tokens and JARM responses, and hand-written rules for them are where `azp`, `nonce` and the token
  hashes go wrong.
- **(b) Issuing ID tokens too.** Rejected: an OpenID provider sets each claim of an ID token from its session, which
  `JwtEncodingParameters` carries as it is; the validation is what callers get wrong.
- **(c) The endpoints and transports with the tokens.** Rejected: each needs HTTP, a store or a session, and the JWT
  packages hold none of them.
- **(d) RFC 7523 as published in 2015, which accepts the token endpoint URL as an audience.** Rejected: RFC 10070
  closes that audience to answer CVE-2025-27370.
- **(e) The eight kinds of JWT, their token rules alone, with RFC 10070's audience and errata set 2's ID token
  audience.** Chosen.

## Consequences

- The stories #141 to #145 build the profiles under this record and the five after it.
- A client assertion whose `aud` is the token endpoint URL is refused, so a client that follows the advice of OpenID
  Connect Core §9 sends the issuer identifier instead.
- A token with several audiences validates as an ID token only when the caller names each other audience as trusted.
- Smell: a profile that calls an endpoint or answers with a protocol's error, or a client assertion audience other
  than the issuer identifier.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — requirements and handlers
- [ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md):
  Selective Disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator
  — Selective Disclosure JWTs
- [ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md):
  DPoP proofs are created and validated by one JOSE service, and their stateful checks stay with the caller
  and
  [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)
  — DPoP
- RFC 9068, RFC 9701, RFC 7523, RFC 10070, RFC 8417, RFC 9493, RFC 9101, RFC 9126, RFC 8935 and RFC 8936
  (rfc-editor.org, read 2026-12-13)
- OpenID Connect Core 1.0 incorporating errata set 2, OpenID Connect Back-Channel Logout 1.0 incorporating errata set
  1, and JARM incorporating errata set 1, OpenID Final of 17 August 2025 (openid.net, read 2026-12-13)
- OpenID Foundation, responsible disclosure notice on `private_key_jwt`, 2025-01-24 (CVE-2025-27370)
- [#140](https://github.com/NCodeGroup/Jose/issues/140) (this decision)
