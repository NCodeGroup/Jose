<!-- template:package-header -->
# NCode.Jwt.AspNetCore

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jwt.AspNetCore%2FNCode.Jwt.AspNetCore.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jwt.AspNetCore#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Opt-in ASP.NET Core support for NCode.Jose: the `Bearer` and `DPoP` authentication schemes and a JSON Web Key Set
endpoint. The `Bearer` scheme reads a JWT from one `Authorization: Bearer` header only, validates it with
`IJwtValidator` under the algorithms, issuer, audience and lifetime the host states, and builds the principal from the
token's claims under their JWT names. A failed token is challenged with `error="invalid_token"` alone, never with a
reason. The package is the only one of the product with a framework reference, to `Microsoft.AspNetCore.App`, and no
other package references it.

## Registration

`AddJwtAuthentication` extends the `AuthenticationBuilder` that `AddAuthentication()` returns and takes the
`IServiceBuilder<JwtLibrary>` that `AddJwtLibrary()` returns, so the scheme can't be registered without the JWT library.
The host refuses to start when the scheme's `ValidationParameters` state no signature algorithms, issuer, audience or
token lifetime, or hold a negative clock skew or maximum age, a maximum lifetime of zero or less, or an algorithm that
isn't registered.

An overload of `AddJwtAuthentication` hands its action the application's services too, so the scheme can validate tokens
against an authority with no key of its own: the provider metadata source that `NCode.Jose.Discovery` registers for the
authority's issuer, bound with `UseProviderMetadataSources`, gives each token the keys of the authority's `jwks_uri`. A
token whose keys can't be fetched, such as from an unreachable authority, is answered with 503 and an
`application/problem+json` body whose `code` is the failure code, never with 401.

## DPoP Scheme

`AddDPoPAuthentication` registers the `DPoP` scheme of RFC 9449. It validates the token of one `Authorization: DPoP`
header under the same stated policy, then the proof of one `DPoP` header with `IDPoPRequestValidator`: its key must be
the one the token's `cnf.jkt` names, its `ath` must hash the token, and it must not have been used before. A failure is
challenged with `invalid_token`, `invalid_dpop_proof` or `use_dpop_nonce` and the `algs` of `ProofAlgorithms`, which
the host must state and which may name only registered signature algorithms that accept only asymmetric keys, or the
host refuses to start. The `Bearer` scheme refuses a DPoP-bound token.

## JSON Web Key Set Endpoint

`MapJsonWebKeySet` maps a GET and HEAD endpoint at the route of the `jwks_uri` the host advertises. It publishes the
public halves of the unexpired keys of the registered key collection provider, or of the `KeyCollectionProvider` its
options set, as `application/jwk-set+json`, and never lists a symmetric key. The answer carries a `Cache-Control`
`max-age`, one hour by default and at most one day, and an `ETag` that a matching `If-None-Match` turns into a 304. CORS
and authorization stay with the host's own policy on the endpoint.

## Related Packages

- `NCode.Jose` registers the projections that export each key's public half.
- `NCode.Jwt` registers the JWT validator the scheme calls.
- `NCode.Jwt.Abstractions` holds the validator's contracts and its validation parameters.
- `NCode.Jose.Discovery` reads an authority's metadata and key set, whose keys the scheme can validate tokens against.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1622](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  the Bearer scheme validates through `IJwtValidator` under a stated policy and reads its token only from the
  `Authorization` header.
- [ADR-1640](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1640-the-dpop-scheme-validates-the-token-then-its-proof-and-answers-each-failure-code-as-rfc-9449-names-it.md):
  the DPoP scheme validates the token, then its proof, and answers each failure code as RFC 9449 names it.
- [ADR-1625](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md):
  a JWK Set is published by an endpoint of the same package with its own media type, a configured max-age and an ETag.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
