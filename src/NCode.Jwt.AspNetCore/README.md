<!-- template:package-header -->
# NCode.Jwt.AspNetCore

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jwt.AspNetCore%2FNCode.Jwt.AspNetCore.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jwt.AspNetCore#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Opt-in ASP.NET Core support for NCode.Jose: the `Bearer` authentication scheme. It reads a JWT from one
`Authorization: Bearer` header only, validates it with `IJwtValidator` under the algorithms, issuer, audience and
lifetime the host states, and builds the principal from the token's claims under their JWT names. A failed token is
challenged with `error="invalid_token"` alone, never with a reason. The package is the only one of the product with a
framework reference, to `Microsoft.AspNetCore.App`, and no other package references it.

## Registration

`AddJwtAuthentication` extends the `AuthenticationBuilder` that `AddAuthentication()` returns and takes the
`IServiceBuilder<JwtLibrary>` that `AddJwtLibrary()` returns, so the scheme can't be registered without the JWT library.
The host refuses to start when the scheme's `ValidationParameters` state no signature algorithms, issuer, audience or
token lifetime.

## Related Packages

- `NCode.Jwt` registers the JWT validator the scheme calls.
- `NCode.Jwt.Abstractions` holds the validator's contracts and its validation parameters.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1622](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  the Bearer scheme validates through `IJwtValidator` under a stated policy and reads its token only from the
  `Authorization` header.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
