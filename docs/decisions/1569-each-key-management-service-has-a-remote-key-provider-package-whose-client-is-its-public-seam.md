# 1569. Each key management service has a remote-key provider package whose client is its public seam

- **Status:** Moved to [NCodeGroup/Secrets ADR-1569](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

The key model's `IRemoteKeyProvider` reaches the keys that a key management service holds
([ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md),
[ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)). The
product reaches three services: AWS Key Management Service, Azure Key Vault and Managed HSM, and Google Cloud KMS. Each
provider needs the service's SDK, a client that reaches the service with the host's own credentials and the call
settings ADR-1568 decision 8 sets, and parsers of the service's key identifiers. A host that signs with keys of one
service takes that service's SDK and no other's. Code outside the product may reach the same service for another
purpose, such as wrapping its own keys under a key the service holds, and a second copy of the client, its call
settings and its identifier rules drifts from the provider's.

This record holds decisions 1, 2 and 5 of
[NCodeGroup/identity ADR-1542](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1542-each-key-management-service-has-a-remote-key-provider-package-in-ncode-jose-and-a-key-wrapper-package-in-ncode-identity.md),
read at `v0.7.4` on 2026-12-05.

## Decision

**Each key management service has one remote-key provider package of the product, named under the key model, that holds
the provider, its descriptors, its options and its registration, and makes the service's client with the host's own
credentials its public seam. The provider lists and destroys keys; which keys to destroy is the host's decision.**

1. **Remote-key provider packages.** `NCode.Jose.Secrets.AwsKms`, `NCode.Jose.Secrets.AzureKeyVault` and
   `NCode.Jose.Secrets.GoogleCloudKms` each hold the provider (`AwsKmsRemoteKeyProvider`,
   `AzureKeyVaultRemoteKeyProvider`, `GoogleCloudKmsRemoteKeyProvider`), its descriptor source
   (`…RemoteKeyDescriptors`), its options and their validator, the registration `Add<Vendor>RemoteKeyProvider()` and
   `Add<Vendor>RemoteKeyProviderIfConfigured()`
   ([ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)),
   and the service's SDK references: `AWSSDK.KeyManagementService`, with `AWSSDK.SecurityToken`, which the AWS SDK
   loads at run time to exchange a web identity token for credentials; `Azure.Identity` and
   `Azure.Security.KeyVault.Keys`; and `Google.Cloud.Kms.V1`. Each references the key model's contracts,
   `NCode.Jose.Secrets.Abstractions`, and no implementation package of the product
   ([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
   decisions 2 and 4).
2. **The service's client is the provider package's public seam.** The client that reaches the service with the host's
   own credentials is public in the provider package: `IAwsKmsClientFactory`, `IAzureKeyVaultClientFactory` and
   `IGoogleCloudKmsClientFactory`, their `Default…` implementations, `AwsKmsClientConfiguration`,
   `AzureDirectoryClients`, and the key identifier parsers `AwsKmsKeyArn`, `AzureKeyVaultKeyId`,
   `GoogleCloudKmsKeyName` and `GoogleCloudKmsChecksum`. Code outside the product that reaches the same service builds
   on them, and a client that reaches a key through another identity belongs to that code. Each registration registers
   its client factory with `TryAdd`, so a host can replace it.
3. **Destruction.** The provider's `ListKeysAsync` and `DestroyKeyAsync` are the product's. The job that decides which
   keys to destroy, by comparing a provider's listing with the keys its host still names, is the host's.

## Options considered

- **The providers in packages outside the product.** Rejected: a key that a service holds is a key-model capability
  (`IRemoteSecretKey`), and a host that signs with one would take packages of another product.
- **Each consumer of a service with its own copy of the client.** Rejected: two copies of the service's client, call
  settings and identifier rules drift.
- **The client in a third package per service.** Rejected: a package per service for one seam, which the provider
  already owns.
- **One provider package per service, whose client is its public seam (chosen).**

## Consequences

- A host that signs with keys of one service takes that service's SDK and no other's.
- Code that reaches the same service takes the provider package's client, so the call settings and the identifier rules
  stay in one place.
- Smell: a copy of a service's client factory or identifier parser outside its provider package, or a provider package
  that references an implementation package of the product.

## References

- [NCodeGroup/identity ADR-1542](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1542-each-key-management-service-has-a-remote-key-provider-package-in-ncode-jose-and-a-key-wrapper-package-in-ncode-identity.md)
  — decisions 1, 2 and 5, split from it
- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — the registration builder
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — opt-in packages
- [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md) — the
  key model's packages
- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) — the
  provider contract
- `src/NCode.Jose.Secrets.AwsKms/NCode.Jose.Secrets.AwsKms.csproj` — a provider package's references
- `src/NCode.Jose.Secrets.AwsKms/Facades/IAwsKmsClientFactory.cs` — a service's client factory
- [#18](https://github.com/NCodeGroup/Jose/issues/18) (this decision)
