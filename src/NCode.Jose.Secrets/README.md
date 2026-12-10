<!-- template:package-header -->
# NCode.Jose.Secrets

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Secrets%2FNCode.Jose.Secrets.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Secrets#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The key model of the NCode.Jose product: RSA, elliptic-curve, symmetric and post-quantum AKP keys, their collections,
providers and factories, and the resolution of remote keys that a key management service holds. An AKP key (RFC 9964)
signs with ML-DSA (FIPS 204). A key's private material stays
encrypted in memory under a key the library makes once per process, through `ISecretKeyMaterialProtector`; a host
replaces it by registering its own before `AddSecretsLibrary()`, and the package uses no ASP.NET Core Data Protection.

## Registration

`services.AddSecretsLibrary()` registers `ISecretKeyMaterialProtector`, `ISecretKeyFactory`,
`ISecretKeyCollectionFactory`, the secret key collection providers, and the remote-key catalogs and resolver, and
returns `IServiceBuilder<SecretsLibrary>`, which `AddJoseLibrary()` and the remote key providers' registrations, such
as `AddAwsKmsRemoteKeyProvider(configuration)`, extend. Its registrations keep any made before them.

## Screening and Building a JSON Web Key

Before it builds a `JsonWebKey` from members it read, such as a key of a JWK Set a client registers or a provider
publishes, a caller screens them with `catalog.ContainsPrivateKeyMaterial(element)` on the registered
`ISecretKeyTypeCatalog`. It resolves the element's `kty` and tests the members under that key type's rules; an element
whose `kty` is missing, not a non-empty string or not registered counts as private when a member is a standard private
name or any registered key type's private member.

Then `catalog.TryCreateJsonWebKey(element, out var key, out var descriptor)` builds the key: an element whose `kty` is
registered becomes a `JsonWebKey` under that key type's rules and returns its descriptor, which says whether the type
suits the caller, such as `IsAsymmetric`; an element whose `kty` is not registered becomes a `JsonWebKey` under the
standard rules with a `null` descriptor, once no member is private to a standard or registered key type; and an element
whose `kty` is missing or not a non-empty string returns `false`. An element that isn't a JSON object or carries a
private member throws `ArgumentException`.

## Related Packages

- `NCode.Jose.Secrets.Abstractions` holds the contracts this package implements.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1585](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md):
  the key type catalog builds a JSON Web Key under its registered key type's rules and reports its descriptor.
- [ADR-1584](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md):
  the key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails
  closed.
- [ADR-1582](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1582-a-generated-key-returns-its-public-half-beside-it-and-only-material-without-a-secret-is-stored-unencrypted.md):
  a generated key returns its public half beside it, and only material without a secret is stored unencrypted.
- [ADR-1578](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md):
  one resolver reads every remote key, one prover proves it, and one exception refuses it.
- [ADR-1579](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md):
  a key signs and encrypts only in its active window, and verifies and decrypts only in its validity window.
- [ADR-1568](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md):
  a remote key provider is described by data and reads, signs and decrypts by key identifier.
- [ADR-1540](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  a secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam.
- [ADR-1562](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md):
  the key model is the package pair NCode.Jose.Secrets.Abstractions and NCode.Jose.Secrets.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
