<!-- template:package-header -->
# NCode.Jose.Secrets

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Secrets%2FNCode.Jose.Secrets.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Secrets#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The key model of the NCode.Jose product: RSA, elliptic-curve, symmetric and post-quantum AKP keys, their collections,
providers and factories, and the resolution of remote keys that a key management service holds. An AKP key (RFC 9964)
signs with ML-DSA (FIPS 204). A key's private material stays encrypted in memory under a key the library makes once per
process, through `ISecretKeyMaterialProtector`; a host replaces it by registering its own before `AddSecretsLibrary()`,
and the package uses no ASP.NET Core Data Protection.

## Registration

`services.AddSecretsLibrary()` registers `ISecretKeyMaterialProtector`, `ISecretKeyFactory`,
`ISecretKeyCollectionFactory`, the secret key collection providers, and the remote-key catalogs and resolver, and
returns `IServiceBuilder<SecretsLibrary>`, which `AddJoseLibrary()` and the remote key providers' registrations, such
as `AddAwsKmsRemoteKeyProvider(configuration)`, extend. Its registrations keep any made before them.

## Related Packages

- `NCode.Jose.Secrets.Abstractions` holds the contracts this package implements.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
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
- [ADR-1592](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  the key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
