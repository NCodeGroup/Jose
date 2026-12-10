<!-- template:package-header -->
# NCode.Cose

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Cose%2FNCode.Cose.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Cose#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Opt-in CBOR Object Signing and Encryption (COSE, RFC 9052 / 9053) for NCode.Jose over `System.Formats.Cbor`:
`COSE_Sign1`, `COSE_Sign`, `COSE_Mac0`, `COSE_Mac`, `COSE_Encrypt0` and `COSE_Encrypt` with the family's JOSE algorithms
and secret keys, and public `COSE_Key` and `COSE_KeySet` conversion. Its signatures include post-quantum ML-DSA
(`ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, FIPS 204, RFC 9964) with `AKP` keys, wherever the platform supports ML-DSA.

## Registration

`builder.AddCoseLibrary()`, or `builder.AddCoseLibrary(options => …)` to configure `CoseOptions`, extends the
`IServiceBuilder<JoseLibrary>` that `AddJoseLibrary()` returns. It registers `ICoseSerializer`, `ICoseKeyConverter` and
the default COSE algorithms, key types and curves with their catalogs, validates the options when the host starts, and
returns `IServiceBuilder<CoseLibrary>`. `AddCoseAlgorithm(…)` on that builder registers a further algorithm.

## Related Packages

- `NCode.Cose.Abstractions` holds the contracts this package implements.
- `NCode.Cwt` builds CBOR Web Tokens on it, and `NCode.Jose` supplies the algorithms and keys.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1409](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family over System.Formats.Cbor and the family's keys and algorithms.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
