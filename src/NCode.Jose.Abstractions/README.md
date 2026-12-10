<!-- template:package-header -->
# NCode.Jose.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Abstractions%2FNCode.Jose.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of the NCode.Jose product's JOSE library: the algorithm model (`Algorithm`, `SignatureAlgorithm`,
`KeyManagementAlgorithm`, `AuthenticatedEncryptionAlgorithm`, `CompressionAlgorithm`) and its `IAlgorithmCollection`,
the signing, encryption and key-management credentials, `CompactJwt`, the JOSE serializer and encoder, DPoP proofs and
the JOSE exceptions. `AlgorithmCodes.DigitalSignature` names the post-quantum ML-DSA signatures, `ML-DSA-44`,
`ML-DSA-65` and `ML-DSA-87` (FIPS 204, RFC 9964), beside the classical ones.

## Registration

The package holds contracts only and registers nothing: `AddJoseLibrary()` from `NCode.Jose` registers their
implementations. A package that signs, encrypts or contributes an algorithm references this package rather than the
implementation.

## Related Packages

- `NCode.Jose` is the implementation.
- `NCode.Jose.Secrets.Abstractions` holds the secret keys the credentials carry.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1389](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md):
  one algorithm name serves every key type and curve it declares.
- [ADR-1565](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md):
  signing and content-key unwrapping are asynchronous from the algorithm to every caller.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
