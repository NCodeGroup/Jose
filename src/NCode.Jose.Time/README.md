<!-- template:package-header -->
# NCode.Jose.Time

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Time%2FNCode.Jose.Time.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Time#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The whole-second precision of the JWT and CWT `NumericDate`: `WithPrecisionInSeconds()` on `DateTime` and
`DateTimeOffset`, and `GetUtcNowWithPrecisionInSeconds()` and `GetTimestampWithPrecisionInSeconds()` on `TimeProvider`,
so a time a package writes equals the `NumericDate` it round-trips through.

## Registration

The package registers nothing: its types are extension methods. Code that reads the clock takes a `TimeProvider` from
dependency injection, which ASP.NET Core and the generic host register.

## Related Packages

- A foundation of the NCode.Jose product that any of its packages may reference
  ([ADR-1566](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md)).
- `NCode.Jwt` and `NCode.Cwt` validate token lifetimes with these values.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
