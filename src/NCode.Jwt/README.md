<!-- template:package-header -->
# NCode.Jwt

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jwt%2FNCode.Jwt.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jwt#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

JSON Web Tokens (RFC 7519) for NCode.Jose: the JWT encoder and validator over the family's JOSE library, with built-in
validation handlers for the token's lifetime, its type and its replay, claim values such as the issuer and audience,
assertions and certificate lifetimes. A token is accepted only as a signed token under the caller's stated algorithm,
key, type and lifetime policy. A token signs and verifies with post-quantum ML-DSA (`ML-DSA-44`, `ML-DSA-65` and
`ML-DSA-87`, FIPS 204, RFC 9964) as with RSA, ECDSA and HMAC, wherever the platform supports ML-DSA.

Its handlers judge every requirement the token profiles of `NCode.Jwt.Abstractions` add, so `AddJwtLibrary()` is all a
host registers to validate a JWT access token, a JWT introspection response, an ID token, a JWT client assertion, a
request object, a JWT-secured authorization response, a security event token or a logout token.

Its handlers also check a token's status in its Token Status List, and its `IJwtStatusListTokenReader` reads a status
list token, both registered by `AddJwtLibrary()`.

## Registration

`builder.AddJwtLibrary()` extends the `IServiceBuilder<JoseLibrary>` that `AddJoseLibrary()` returns, registers
`IJwtEncoder`, `IJwtValidator`, the built-in validation handlers and `IX509ChainKeyResolver`, which takes a token's
key from its `x5c` certificate chain once the chain builds to the trust anchors `UseX509CertificateChain` names, and
returns `IServiceBuilder<JwtLibrary>`. `AddJwtValidationHandler<THandler>()` on that builder adds a handler of a
requirement of your own.

<!-- snippet: JwtRegistration -->
```cs
services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
```
<!-- endSnippet -->

## Related Packages

- `NCode.Jwt.Abstractions` holds the contracts this package implements.
- `NCode.Jose` is the JOSE library it builds on, and `NCode.Jwt.SdJwt` builds on it.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1154](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens by requirements and handlers under the caller's stated policy.
- [ADR-1677](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1677-the-x5c-key-resolver-is-a-service-of-the-jwt-library-that-addjwtlibrary-registers.md):
  the x5c key resolver is a service of the JWT library that AddJwtLibrary registers.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
