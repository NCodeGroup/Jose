<!-- template:package-header -->
# NCode.Jose.Secrets

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Secrets%2FNCode.Jose.Secrets.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Secrets#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The key model of the NCode.Jose product: RSA, elliptic-curve, symmetric and AKP keys, their collections, providers and
factories, and the resolution of remote keys that a key management service holds. A key's private material stays
encrypted in memory under a key the library makes once per process, through `ISecretKeyMaterialProtector`; a host
replaces it by registering its own before `AddSecretsLibrary()`, and the package uses no ASP.NET Core Data Protection.

## Registration

`services.AddSecretsLibrary()` registers `ISecretKeyMaterialProtector`, `ISecretKeyFactory`,
`ISecretKeyCollectionFactory`, the secret key collection providers, and the remote-key catalogs and resolver, and
returns `IServiceBuilder<SecretsLibrary>`, which `AddJoseLibrary()` and the remote key providers' registrations, such
as `AddAwsKmsRemoteKeyProvider(configuration)`, extend. Its registrations keep any made before them.

## Related Packages

- `NCode.Jose.Secrets.Abstractions` holds the contracts this package implements.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [Encryption at rest](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/encryption-at-rest.md)
- [Remote keys](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/remote-keys.md)
- [Key rollover](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/key-rollover.md)
- [ADR-1568](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md):
  a remote key provider is described by data and reads, signs and decrypts by key identifier.
- [ADR-1540](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  a secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam.
- [ADR-1562](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md):
  the key model is the package pair NCode.Jose.Secrets.Abstractions and NCode.Jose.Secrets.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
