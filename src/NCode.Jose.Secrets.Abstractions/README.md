<!-- template:package-header -->
# NCode.Jose.Secrets.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Secrets.Abstractions%2FNCode.Jose.Secrets.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Secrets.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of the key model that the JOSE, JWT, COSE and CWT libraries sign, encrypt and agree with: `SecretKey` and
its kinds (`RsaSecretKey`, `EccSecretKey`, `SymmetricSecretKey`, `AkpSecretKey`), key generation and import parameters,
`ISecretKeyFactory`, `ISecretKeyMaterialProtector`, which protects a key's private material in memory,
`ISecretKeyCollection` and its providers, the key type and curve catalogs (`ISecretKeyTypeCatalog`, whose
`ContainsPrivateKeyMaterial(element)` and `TryCreateJsonWebKey(element, out key, out descriptor)` extensions screen a
JSON Web Key element for private key material and build a `JsonWebKey` under its registered key type's rules, and
`IEccCurveCatalog`), the remote-key contracts (`IRemoteSecretKey`, `IRemoteKeyProvider`, `IRemoteKeyResolver` and their
catalogs), and the `SecretsLibrary` marker. An `AkpSecretKey` holds a post-quantum ML-DSA key (FIPS 204), the AKP key
type of RFC 9964.

## Registration

The package holds contracts only and registers nothing: `AddSecretsLibrary()` from `NCode.Jose.Secrets` registers
their implementations. A key type a package contributes is an `ISecretKeyTypeDescriptor` it registers.

## Related Packages

- `NCode.Jose.Secrets` is the implementation.
- `NCode.Jwk` holds the JSON Web Key model the key types publish their public halves in.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1585](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md):
  the key type catalog builds a JSON Web Key under its registered key type's rules and reports its descriptor.
- [ADR-1584](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md):
  the key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails
  closed.
- [ADR-1575](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  a remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally.
- [ADR-1579](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md):
  a key signs and encrypts only in its active window, and verifies and decrypts only in its validity window.
- [ADR-1562](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md):
  the key model is the package pair NCode.Jose.Secrets.Abstractions and NCode.Jose.Secrets.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
