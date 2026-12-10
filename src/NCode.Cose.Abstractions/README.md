<!-- template:package-header -->
# NCode.Cose.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Cose.Abstractions%2FNCode.Cose.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Cose.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of CBOR Object Signing and Encryption (COSE, RFC 9052 / 9053) for NCode.Jose: the labels and values of
COSE maps, the algorithm, key type and curve vocabularies as registered data, the signer, recipient and verification
parameters, the `COSE_Key` converter, the `ICoseSerializer` and the `CoseLibrary` marker. `CoseAlgorithms` and
`CoseKeyTypeDescriptors` describe the post-quantum ML-DSA signatures, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`
(FIPS 204, RFC 9964), and their `AKP` key type.

## Registration

The package holds contracts only and registers nothing: `AddCoseLibrary()` from `NCode.Cose` registers their
implementations.

## Related Packages

- `NCode.Cose` is the implementation.
- `NCode.Cwt.Abstractions` builds the CWT contracts on these.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1409](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
