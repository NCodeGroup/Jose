# 1577. A remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys recoverably

- **Status:** Moved to [NCodeGroup/Secrets ADR-1577](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

A host that creates keys in a key management service also reclaims them: a creation whose record the host fails to
commit, or a destruction that fails, leaves a key that no stored secret names, and the host's own job compares a
provider's listing with the keys the host still names and destroys the rest
([ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md)
decision 3). These forces shape `IRemoteKeyProvider.ListKeysAsync`, `RetagKeyAsync`, `IsInLocation` and
`DestroyKeyAsync`
([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)
decision 1):

- **Listing is the boundary of destruction.** A key that a listing returns may be destroyed, so a listing holds only
  the keys the host created for one deployment in one location, which the tags or labels under the host's prefix tell
  ([ADR-1574](1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md)).
- **A key can pass to another deployment.** Deployments that share a region, a vault or a key ring can hand a key from
  one to the other, such as when an owner moves between them; the key keeps its identifier and its private half, and
  only its deployment tag tells whose listing returns it.
- **A key's identifier names its location.** An AWS KMS key ARN names its region, a Key Vault key identifier its
  vault, and a Cloud KMS crypto key version name its key ring, so a provider reaches a key where its identifier names
  it, whatever location its options configure (ADR-1568).
- **A destruction can be wrong.** A wrong listing or a lost reference destroys a key still in use, and each service
  can keep a destroyed key recoverable for a while.
- **An operator bounds where keys are created.** A host's keys stay in the regions an operator allows, such as for
  data residency.

This record holds decisions 3, 9, 11 and 12 of
[NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md),
and the location check of decision 4 and the retagging of decision 6 of
[NCodeGroup/identity ADR-1514](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1514-a-tenant-moves-between-cells-of-one-region-through-an-encrypted-export-and-import.md),
for the product's code, read at `v0.8.1` on 2026-12-06.

## Decision

**A provider lists only the enabled keys of its configured location that carry the host's group and deployment tags,
retags and destroys a key where its identifier names it, and leaves every key it destroys recoverable for the
service's window.**

1. **Listing stays in the configured location.** `ListKeysAsync(RemoteKeyListRequest { Deployment })` streams a
   `RemoteKeyListing { KeyId, GroupName, CreatedWhen, OwnerId, SecretId }` for each enabled key of the configured
   location whose `group` tag or label under the prefix is set and whose `deployment` one equals the request's
   (ADR-1574 decision 4). A key that is disabled, scheduled for deletion or destroyed, or whose tags cannot be read, is
   not listed.
   - AWS KMS: `ListKeys` in `Region`, 1,000 keys a page, then `ListResourceTags` for each key and `DescribeKey` for
     each key whose tags carry a group and the request's deployment; it lists a customer-managed key in the state
     `Enabled`, and skips a key that is gone or whose tags the identity may not read.
   - Azure Key Vault: the vault's keys whose own tags carry the `group` tag, then each one's enabled versions whose
     tags carry a group and the request's deployment.
   - Google Cloud KMS: the key ring's crypto keys whose labels carry a group and the request's deployment, then each
     one's versions in the state `ENABLED`. Its labels name no owner or secret, so `OwnerId` and `SecretId` are null.
2. **`IsInLocation` reads only the identifier and the options.** It returns `true` when the key's identifier names the
   configured location: the ARN's region is `Region`, the Key Vault identifier's scheme, host and port are
   `VaultUri`'s, compared ignoring case, or the Cloud KMS version's crypto key lies in `KeyRing`. It returns `false`
   for any other key, for an identifier the provider does not read and for a provider without a location, and never
   calls the service. A caller that hands a key to another deployment asks that deployment's provider first, because
   that deployment lists only its own location.
3. **Retagging rewrites the deployment where the key lives.** `RetagKeyAsync(keyId, deployment)` sets the `deployment`
   tag or label under the prefix and keeps the key's other tags and labels. AWS KMS writes the tag on the key with
   `TagResource`. Azure Key Vault reads the key version's tags and writes them back with the new deployment, on that
   version. Google Cloud KMS reads the crypto key's labels and writes them back, so every version of the crypto key
   carries the new deployment. It reaches the key where its identifier names it, writes the tag whether or not the key
   carries the prefix, completes for a key that is missing, and throws `InvalidOperationException` when the options
   name no prefix (ADR-1574 decision 2).
4. **Every destruction is recoverable.** `DestroyKeyAsync` acts where the identifier names the key, and completes for
   a key that is missing or already destroyed.
   - AWS KMS schedules the key's deletion after `AwsKmsRemoteKeyProviderOptions.PendingWindowInDays`, from 7 to 30 and
     30 by default, during which the key can be restored; a key already pending deletion completes, and a key in
     another state that refuses the schedule throws.
   - Azure Key Vault disables the key version, because Key Vault deletes whole keys only, and never deletes or purges
     it; a disabled version can be enabled again.
   - Google Cloud KMS schedules the destruction of the crypto key version for the crypto key's scheduled-destruction
     period, which the provider leaves at the service's default; a version already scheduled or destroyed completes.
5. **The allowed regions bound the configured location.** `AwsKmsRemoteKeyProviderOptions.AllowedRegions` and
   `GoogleCloudKmsRemoteKeyProviderOptions.AllowedLocations`, empty by default, list the AWS regions and Cloud KMS
   locations where the provider may create and list keys. When a list is not empty, the options validator fails at
   startup when the list holds neither `Region` nor the location of `KeyRing`. A host may set either list through
   post-configuration of the options. A key that a provider uses, retags or destroys by its identifier is reached where
   the identifier names it, inside the lists or not. An Azure Key Vault provider has one vault, `VaultUri`, and no list.

## Options considered

- **Listing every key in the location.** Rejected: the host's job would destroy the keys of another application or
  deployment that share the location (ADR-1574).
- **Finding orphans from the stored references alone.** Rejected: the keys a host loses track of are the ones no
  reference names, and only the service still lists them.
- **Refusing to retag a key outside the configured location.** Rejected: the deployment that receives a key checks it
  with its own provider's `IsInLocation`, and the provider that retags it reaches it where its identifier names it.
- **Deleting a key at once.** Rejected: a wrong destruction would be final, and each service's recovery window gives an
  operator time to restore the key.
- **Refusing a key identifier outside the allowed regions on every call.** Rejected: a provider reads, signs with,
  decrypts with and destroys a key where its identifier names it, so a host keeps using a key that an operator created
  elsewhere; the lists bound the keys that the host creates and lists itself.
- **A listing bounded by the location and the host's tags, retagging and destruction by identifier, recoverable
  destruction, and allowed regions that bound the configured location (chosen).**

## Consequences

- A host's job destroys only keys that its own listing returns, so it never destroys a key of another application,
  deployment or location.
- A destroyed key stays restorable for AWS KMS's pending window, as a disabled version in Azure Key Vault until an
  operator deletes its key, and for Cloud KMS's scheduled-destruction period.
- A key whose tags or labels a provider cannot read is never listed, so the host's job never destroys it.
- Retagging a Google Cloud KMS key moves every version of its crypto key, because Cloud KMS labels the crypto key, not
  the version.
- A listing costs calls in proportion to the keys of the location: the AWS KMS provider reads each key's tags, and
  the metadata of each key whose tags match.
- A key used outside the allowed regions keeps working: the lists say only where a host creates and lists keys.
- Smell: a listing that returns a disabled key or another deployment's key, a destruction that cannot be undone, a
  provider that deletes or purges a Key Vault key, or a retag that drops a key's other tags.

## References

- [NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md)
  — decisions 3, 9, 11 and 12, split from it
- [NCodeGroup/identity ADR-1514](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1514-a-tenant-moves-between-cells-of-one-region-through-an-encrypted-export-and-import.md)
  — the location check of decision 4 and the retagging of decision 6, split from it
- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) — the
  provider contract
- [ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md) —
  the host's job that destroys keys
- [ADR-1574](1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md) — the prefix
  that listing and retagging read
- `src/NCode.Jose.Secrets.Abstractions/RemoteKeys/IRemoteKeyProvider.cs` — the members
- `src/NCode.Jose.Secrets.AwsKms/AwsKmsRemoteKeyProvider.cs`,
  `src/NCode.Jose.Secrets.AzureKeyVault/AzureKeyVaultRemoteKeyProvider.cs` and
  `src/NCode.Jose.Secrets.GoogleCloudKms/GoogleCloudKmsRemoteKeyProvider.cs` — listing, retagging, location and
  destruction
- `src/NCode.Jose.Secrets.AwsKms/Options/AwsKmsRemoteKeyProviderOptionsValidator.cs` and
  `src/NCode.Jose.Secrets.GoogleCloudKms/Options/GoogleCloudKmsRemoteKeyProviderOptionsValidator.cs` — the allowed
  regions
- [#32](https://github.com/NCodeGroup/Jose/issues/32) (this decision)
