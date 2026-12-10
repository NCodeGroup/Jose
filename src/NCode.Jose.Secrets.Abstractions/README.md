<!-- template:package-header -->
# NCode.Jose.Secrets.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Secrets.Abstractions%2FNCode.Jose.Secrets.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Secrets.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of the key model that the JOSE, JWT, COSE and CWT libraries sign, encrypt and agree with: `SecretKey` and
its kinds (`RsaSecretKey`, `EccSecretKey`, `SymmetricSecretKey`, `AkpSecretKey`), key generation and import parameters,
`ISecretKeyFactory`, `ISecretKeyMaterialProtector`, which protects a key's private material in memory,
`ISecretKeyCollection` and its providers, the key type and curve catalogs (`ISecretKeyTypeCatalog` and
`IEccCurveCatalog`), the remote-key contracts (`IRemoteSecretKey`, `IRemoteKeyProvider`, `IRemoteKeyResolver` and their
catalogs), and the `SecretsLibrary` marker. An `AkpSecretKey` holds a post-quantum ML-DSA key (FIPS 204), the AKP key
type of RFC 9964.

## Registration

The package holds contracts only and registers nothing: `AddSecretsLibrary()` from `NCode.Jose.Secrets` registers
their implementations. A key type a package contributes is an `ISecretKeyTypeDescriptor` it registers.

## Related Packages

- `NCode.Jose.Secrets` is the implementation.
- `NCode.Jose.Abstractions` holds a key's JSON Web Key form: the projection of each key type, which reads and writes
  the public key material this package imports and exports.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1575](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  a remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally.
- [ADR-1579](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md):
  a key signs and encrypts only in its active window, and verifies and decrypts only in its validity window.
- [ADR-1592](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  the key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
