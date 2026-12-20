# 1562. The key model is the package pair NCode.Jose.Secrets.Abstractions and NCode.Jose.Secrets

- **Status:** Superseded by 1592
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

The key model is what the product's algorithms sign, verify, encrypt and agree keys with: `SecretKey` and its
families, the key types
([ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)),
key material and its protection in memory
([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)),
key collections, and keys that a key management service holds. Each capability is an `.Abstractions` package of
contracts and an implementation package
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)),
and each package is named for what it implements
([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)).

A key that a key management service holds signs, decrypts and agrees keys through `IRemoteKeyResolver` and
`IRemoteKeyProvider`. `IRemoteKeyProvider` is one contract that also creates, lists, retags and destroys a key,
described by its `RemoteKeyProviderDescriptor`. Its members take the request, result and listing types of
`RemoteKeys/`, and every other type of the folder serves the providers. Each provider is a
package of the product: `NCode.Jose.Secrets.AwsKms`, `NCode.Jose.Secrets.AzureKeyVault` and
`NCode.Jose.Secrets.GoogleCloudKms`.

This record holds the key-model decisions of
[NCodeGroup/identity ADR-1539](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1539-the-key-model-is-a-package-pair-of-ncode-jose-and-secrets-management-stays-in-ncode-identity-and-builds-on-it.md)
(decisions 1 and 2), read at `v0.7.4` on 2026-12-05.

## Decision

**The key model is the pair `NCode.Jose.Secrets.Abstractions`, its contracts, and `NCode.Jose.Secrets`, their
implementation.**

1. **The key model's contracts.** `NCode.Jose.Secrets.Abstractions` holds `Keys/`, with `SecretKey` and
   `IRemoteSecretKey`, `KeyTypes/`, `KeyMaterial/`, `Collections/`, all of `RemoteKeys/`, and `SecretEncodings`,
   `SecretKeyTypes`, `SecretKeyUses` and `SecretsLibrary`. It holds all of `RemoteKeys/` because a remote key signs
   through `IRemoteKeyProvider`, one contract whose members take the folder's request, result and listing types,
   every other type of the folder serves the providers, and each provider is a package of the product.
2. **The key model's implementation.** `NCode.Jose.Secrets` implements the key model and holds nothing else.
   `AddSecretsLibrary()` registers it and returns `IServiceBuilder<SecretsLibrary>`.

## Options considered

- **Only the remote-key contracts that `IRemoteSecretKey` names (`RemoteKeyBinding`) in the key model.** Rejected: a
  remote key signs through `IRemoteKeyProvider`, and a provider without its creation, listing and destruction members
  is a second contract for one service.
- **`IRemoteKeyProvider` split into operating and lifecycle contracts.** Rejected: a provider is one contract
  described by data, and a provider that creates no keys says so in its `RemoteKeyProviderDescriptor`
  (`CreatesKeys`).
- **One contracts package and one implementation package for the whole key model (chosen).**

## Consequences

- The product's other packages build on `NCode.Jose.Secrets.Abstractions`; each provider package implements
  `IRemoteKeyProvider` over it and references no `NCode.Jose.Secrets`.
- A host registers the key model with `AddSecretsLibrary()`.
- Smell: a key-model contract that `NCode.Jose.Secrets` implements declared outside `NCode.Jose.Secrets.Abstractions`,
  or a provider package that references `NCode.Jose.Secrets`.

## References

- [NCodeGroup/identity ADR-1539](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1539-the-key-model-is-a-package-pair-of-ncode-jose-and-secrets-management-stays-in-ncode-identity-and-builds-on-it.md)
  — decisions 1 and 2, split from it
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product's package names
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — key material in memory
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — the contracts and implementation pair
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the key types
- `src/NCode.Jose.Secrets.Abstractions/Keys/IRemoteSecretKey.cs` — a key held remotely
- `src/NCode.Jose.Secrets.Abstractions/RemoteKeys/IRemoteKeyProvider.cs` — the one remote-key contract
- `src/NCode.Jose.Secrets/DefaultRegistration.cs` — the key model's registration
- [#16](https://github.com/NCodeGroup/Jose/issues/16) (this decision)
