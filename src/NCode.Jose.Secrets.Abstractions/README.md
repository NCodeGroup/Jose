# NCode.Jose.Secrets.Abstractions

The contracts of the key model that the JOSE, JWT, COSE and CWT libraries sign, encrypt and agree with: `SecretKey` and
its kinds (`RsaSecretKey`, `EccSecretKey`, `SymmetricSecretKey`, `AkpSecretKey`), key generation and import parameters,
`ISecretKeyFactory`, `ISecretKeyMaterialProtector`, which protects a key's private material in memory,
`ISecretKeyCollection` and its providers, the key type and curve catalogs (`ISecretKeyTypeCatalog`, `IEccCurveCatalog`),
the remote-key contracts (`IRemoteSecretKey`, `IRemoteKeyProvider`, `IRemoteKeyResolver` and their catalogs), and the
`SecretsLibrary` marker.

## Registration

The package holds contracts only and registers nothing: `AddSecretsLibrary()` from `NCode.Jose.Secrets` registers
their implementations. A key type a package contributes is an `ISecretKeyTypeDescriptor` it registers.

## Related Packages

- `NCode.Jose.Secrets` is the implementation.
- `NCode.Jwk` holds the JSON Web Key model the key types publish their public halves in.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [Remote keys](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/remote-keys.md)
- [Key rollover](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/key-rollover.md)
- [ADR-1562](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md):
  the key model is the package pair NCode.Jose.Secrets.Abstractions and NCode.Jose.Secrets.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
