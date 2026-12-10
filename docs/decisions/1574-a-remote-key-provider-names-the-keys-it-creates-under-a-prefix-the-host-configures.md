# 1574. A remote key provider names the keys it creates under a prefix the host configures

- **Status:** Moved to [NCodeGroup/Secrets ADR-1574](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md)
- **Date:** 2026-12-05
- **Deciders:** NCode Group
- **Amends:** 1568

## Context

Each remote key provider writes names onto the keys it creates in a key management service and reads them back. The
AWS KMS provider tags a key with its owner, secret, algorithm, group and deployment and gives it a description; the
Azure Key Vault provider tags each key version the same way; the Google Cloud KMS provider labels each crypto key with
its group, algorithm and deployment. `ListKeysAsync` finds a host's keys by those tags and labels, `RetagKeyAsync`
rewrites the deployment one, and a caller's sweep destroys the listed keys that no stored secret names
([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)
decisions 1 and 12). These forces shape how the keys are named:

- **The names say which application owns a key.** An operator reads them in the service's console and billing, and
  writes them into tag policies and attribute-based access control, such as an IAM condition on
  `aws:ResourceTag/<key>` for AWS KMS. A name fixed to one application misnames every other application's keys.
- **Listing is the boundary of destruction.** Two applications that create keys in one region, vault or key ring under
  the same tag names and the same deployment name list each other's keys, and each one's sweep destroys keys that only
  the other's secrets name. The deployment is the caller's name for one instance of an application, such as
  `production`, and does not tell applications apart.
- **The caller names the group.** The caller computes `RemoteKeyCreationRequest.GroupName` (ADR-1568 decision 12),
  which is the name of the Key Vault key or Cloud KMS crypto key, so the prefix a group name begins with is the
  caller's naming.
- **Each service constrains names.** An AWS tag key is 1 to 128 characters and cannot begin with `aws:`; a Cloud KMS
  label key is 1 to 63 lowercase letters, digits, `_` and `-` that begins with a lowercase letter
  ([AWS KMS tags](https://docs.aws.amazon.com/kms/latest/developerguide/tagging-keys.html),
  [Cloud KMS labels](https://cloud.google.com/kms/docs/creating-managing-labels), read 2026-12-05).
- **A key keeps the names it was created with.** A key is used by its identifier whatever its tags; only listing and
  retagging read them.

## Decision

**The host names its keys: each provider's options take the prefix of the tag or label keys it writes and reads,
required when the provider has a key-creation location, and the caller names each key's group. The product fixes no
application's name onto a key.**

1. **The prefix is an option of each provider.** `AwsKmsRemoteKeyProviderOptions.TagPrefix`,
   `AzureKeyVaultRemoteKeyProviderOptions.TagPrefix` and `GoogleCloudKmsRemoteKeyProviderOptions.LabelPrefix` are
   bound from `SecretProtection:RemoteKeyProviders:<Vendor>` with the vendor's location (ADR-1568 decision 13), each
   named in the service's own term.
2. **A provider that creates keys requires the prefix, and its validator checks it when the host starts**
   ([project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)).
   Each vendor's options validator fails when the location is set and the prefix is not, and fails a prefix that is
   not 1 to 32 lowercase letters and digits in groups separated by single hyphens, beginning with a letter
   (`^[a-z][a-z0-9]*(-[a-z0-9]+)*\z`), which every service takes as the start of a tag or label key; the AWS
   validator also refuses `aws`. A provider without a location needs no prefix, and without one its `CreateKeyAsync`,
   `ListKeysAsync` and `RetagKeyAsync` throw `InvalidOperationException`.
3. **A name is the prefix and a fixed name.** The AWS KMS provider writes the tags `<prefix>:owner`, `<prefix>:secret`,
   `<prefix>:algorithm`, `<prefix>:group` and `<prefix>:deployment` and describes a key as
   `<prefix> key <secret> of <owner>`. The Azure Key Vault provider writes the tags `<prefix>-owner`, `<prefix>-secret`,
   `<prefix>-algorithm`, `<prefix>-group` and `<prefix>-deployment`. The Google Cloud KMS provider writes the labels
   `<prefix>-group`, `<prefix>-algorithm` and `<prefix>-deployment`. `RetagKeyAsync` rewrites the `deployment` one.
4. **Listing finds the host's keys by its prefix.** `ListKeysAsync` lists a key whose `group` tag or label under the
   prefix is set and whose `deployment` one equals the request's deployment. The Azure Key Vault provider reads a
   key's versions only when the key's own tags carry the prefix's `group` tag.
5. **The caller names the group.** The product holds no group-name prefix. `RemoteKeyCreationRequest.GroupName` is the
   caller's: a valid key name for every provider that begins with a name of the caller's own, so a group never names
   another application's Key Vault key or Cloud KMS crypto key in the location.
6. **A host finds the keys it created by the prefix they carry.** A host whose keys carry tags such as
   `ncode-identity:owner` and labels such as `ncode-identity-group` sets the prefix `ncode-identity` and keeps its own
   group names, and lists and retags those keys. The product holds no list of other names and moves no tag: it is
   pre-release
   ([ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)),
   and a key whose tags carry no configured prefix keeps signing, decrypting and being destroyed by its identifier,
   and no listing returns it.

This record amends ADR-1568 decision 12: `ListKeysAsync` lists the keys whose group and deployment tags or labels
carry the host's prefix and the request's deployment, and the product holds no group-name prefix.

## Options considered

- **Fixed names of the product, such as `ncode-jose:owner`.** Rejected: every application that uses the product
  shares one set of names, so two of them in one location with one deployment name destroy each other's keys, and an
  operator's tag policy or access condition cannot tell them apart.
- **Fixed names with an optional prefix that defaults to the product's name.** Rejected: the default is the shared name
  above, so the hazard stays for every host that never sets it.
- **The prefix on each request.** Rejected: `RetagKeyAsync` and every request would carry it, a host could create
  under one prefix and list under another, and a wrong value would surface at the first call instead of at startup.
- **One prefix for every provider in a shared section.** Rejected: each vendor's section stands alone (ADR-1568
  decision 13), a host registers only the vendors it uses, and a shared section needs a registration and a validator
  of its own.
- **A group-name prefix in the product.** Rejected: the caller computes the group name, and a prefix the product fixes
  is one application's naming inside every other's keys.
- **A prefix per provider that the host sets, required with the location, and group names that are the caller's alone
  (chosen).**

## Consequences

- A host that creates keys sets one more option per provider, and a host that misses it fails at startup with a
  message that names the setting.
- Two applications in one location list only their own keys while their prefixes differ; two hosts of one
  application tell their keys apart by deployment.
- An operator's tag policies and access conditions name the host's prefix.
- A host that does not set the prefix its keys carry lists none of them: its sweep leaves them in place and never
  destroys them, and they keep working by identifier.
- Smell: a tag, label or description that names an application in a provider's code, a group-name prefix in the
  product, or a listing that reads a tag outside the configured prefix.

## References

- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) — the
  provider contract; this record amends its decision 12
- [ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md) —
  the provider packages
- [project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md) —
  configuration is validated at startup
- [ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md) — the
  product is pre-release
- `src/NCode.Jose.Secrets.AwsKms/AwsKmsRemoteKeyProvider.cs`,
  `src/NCode.Jose.Secrets.AzureKeyVault/AzureKeyVaultRemoteKeyProvider.cs` and
  `src/NCode.Jose.Secrets.GoogleCloudKms/GoogleCloudKmsRemoteKeyProvider.cs` — the names
- [#40](https://github.com/NCodeGroup/Jose/issues/40) (this decision)
