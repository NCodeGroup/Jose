# 1576. Each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls

- **Status:** Moved to [NCodeGroup/Secrets ADR-1576](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

The product's three remote key providers, `NCode.Jose.Secrets.AwsKms`, `NCode.Jose.Secrets.AzureKeyVault` and
`NCode.Jose.Secrets.GoogleCloudKms`
([ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md)),
each describe their rows as data
([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)
decision 5). These forces shape what each one holds, creates and calls:

- **The services differ.** AWS KMS signs, decrypts with RSA-OAEP and derives ECDH shared secrets; Azure Key Vault signs
  and unwraps a content key with RSA-OAEP; Google Cloud KMS signs and decrypts with RSA-OAEP. Neither Azure Key Vault
  nor Google Cloud KMS agrees keys, and each service has its own algorithm and key-size rows.
- **A service fixes a key's purpose when it creates the key.** AWS KMS takes a key usage, Azure Key Vault a list of
  key operations and Google Cloud KMS a purpose, and each refuses an operation the key was not created for.
- **A key's protection level is chosen when it is created.** Azure Key Vault and Google Cloud KMS create a key either
  in a hardware security module or in software.
- **A host's identity is granted permissions.** An identity that holds only the permissions of the operations a
  provider calls cannot do more with the service than the provider does, and a permission no provider needs, such as
  deleting or purging a Key Vault key, is one an operator withholds.

This record holds decisions 12 to 14 of
[NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md),
and the permissions of decision 10 of
[NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md),
for the product's code, read at `v0.8.1` on 2026-12-06.

## Decision

**Each provider holds the rows its service serves, creates each key for its row's kind alone, in a hardware security
module by default where the service offers the choice, and calls only the operations below, so a host's identity
needs only their permissions.**

1. **Rows.** Every signing row has the service sign the digest of the signing input.
   - AWS KMS (`aws-kms`): `RS256`, `RS384`, `RS512`, `PS256`, `PS384` and `PS512` on RSA keys of 2048, 3072 and 4096
     bits; `ES256`, `ES384` and `ES512` on `P-256`, `P-384` and `P-521`, whose signature the service returns as DER;
     `RSA-OAEP` and `RSA-OAEP-256` on RSA keys of 2048, 3072 and 4096 bits; and `ECDH-ES`, `ECDH-ES+A128KW`,
     `ECDH-ES+A192KW` and `ECDH-ES+A256KW` on `P-256`, `P-384` and `P-521`, through `DeriveSharedSecret`.
   - Azure Key Vault (`azure-key-vault`): the same signing rows, whose ECDSA signature the service returns as `r‖s`,
     and `RSA-OAEP` and `RSA-OAEP-256` on RSA keys of 2048, 3072 and 4096 bits, through `UnwrapKey`.
   - Google Cloud KMS (`google-cloud-kms`): `RS256` and `PS256` on RSA keys of 2048, 3072 and 4096 bits, and `RS512`
     and `PS512` on 4096 bits; `ES256` on `P-256` and `ES384` on `P-384`, whose signature the service returns as DER;
     and `RSA-OAEP` and `RSA-OAEP-256` on RSA keys of 2048, 3072 and 4096 bits, and `RSA-OAEP-512` on 4096 bits.

   The Azure Key Vault and Google Cloud KMS providers hold no key agreement row, and their `DeriveSharedSecretAsync`
   throws `NotSupportedException`.
2. **A key is created for its row's kind alone.** The AWS KMS provider creates a key of the row's key specification
   with the key usage `SIGN_VERIFY`, `ENCRYPT_DECRYPT` or `KEY_AGREEMENT`. The Azure Key Vault provider creates an RSA
   or EC key with the operations `Sign` and `Verify` for a signing row, or `UnwrapKey` for a decryption row. The Google
   Cloud KMS provider creates a crypto key with the purpose `ASYMMETRIC_SIGN` or `ASYMMETRIC_DECRYPT` and the row's
   algorithm in its version template. `GetPublicKeyAsync` refuses a key whose usage, specification or algorithm differs
   from the row's, or whose operations lack the one the row needs, with `CryptographicException`
   (ADR-1568 decision 10).
3. **A group's keys.** The caller names each key's group
   ([ADR-1574](1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md)
   decision 5). AWS KMS keeps no versions of an asymmetric key, so each key is a new KMS key tagged with its group.
   Azure Key Vault creates each key as a new version of the key named after the group with the suffix `-h` for a
   hardware-protected key or `-s` for a software-protected one. Google Cloud KMS creates each key as a new version of
   the crypto key named the same way in the configured key ring, and creates that crypto key, without a version, the
   first time. The suffix separates the keys of the two protection levels, so a change of the option never adds a
   version of the other level to an existing key.
4. **Hardware protection by default.** `AzureKeyVaultRemoteKeyProviderOptions.HardwareProtected` and
   `GoogleCloudKmsRemoteKeyProviderOptions.HardwareProtected` are `true` by default, so Azure Key Vault creates an
   HSM-protected key and Google Cloud KMS a key of protection level `HSM`; `false` creates a software key. The AWS KMS
   provider names no key store or origin, so the service creates each key in its default key store.
5. **A host's identity needs only the permissions of the calls its provider makes**, and only of the members it uses.
   - AWS KMS: `kms:CreateKey` and `kms:TagResource` to create a tagged key; `kms:GetPublicKey`, `kms:Sign`,
     `kms:Decrypt` and `kms:DeriveSharedSecret` to use one; `kms:ScheduleKeyDeletion` and `kms:DescribeKey` to destroy
     one; `kms:ListKeys`, `kms:ListResourceTags` and `kms:DescribeKey` to list keys; and `kms:TagResource` to retag one.
   - Azure Key Vault: the key permissions `create`, `get`, `sign` and `unwrapKey`, `list` to list keys and their
     versions, and `update` to disable and retag a key version. No provider call deletes or purges a key.
   - Google Cloud KMS: `cloudkms.cryptoKeys.create` and `cloudkms.cryptoKeyVersions.create` to create a key;
     `cloudkms.cryptoKeyVersions.get`, `cloudkms.cryptoKeyVersions.viewPublicKey`,
     `cloudkms.cryptoKeyVersions.useToSign` and `cloudkms.cryptoKeyVersions.useToDecrypt` to use one;
     `cloudkms.cryptoKeyVersions.destroy` to destroy one; `cloudkms.cryptoKeys.list` and
     `cloudkms.cryptoKeyVersions.list` to list keys; and `cloudkms.cryptoKeys.get` and `cloudkms.cryptoKeys.update` to
     retag one.

   The names are the services' own
   ([AWS KMS permissions](https://docs.aws.amazon.com/kms/latest/developerguide/kms-api-permissions-reference.html),
   [Key Vault access policies](https://learn.microsoft.com/azure/key-vault/general/assign-access-policy),
   [Cloud KMS permissions](https://cloud.google.com/kms/docs/reference/permissions-and-roles), read 2026-12-06).

## Options considered

- **A key that serves every operation its service allows.** Rejected: one key would both sign and decrypt, and the
  row the caller chose is one kind.
- **Azure Key Vault `Decrypt` for the RSA-OAEP rows.** Rejected: Key Vault unwraps a content key through `UnwrapKey`,
  so a decryption key needs no general decryption operation.
- **Software keys by default.** Rejected: a key held in a hardware security module resists extraction, and a host
  that accepts software keys sets `HardwareProtected` to `false`.
- **One key name for both protection levels.** Rejected: a change of the option would add versions of the other level
  to a group's key, so one key would mix hardware and software versions.
- **A role the product names, such as Key Vault Crypto Officer.** Rejected: it grants deleting and purging keys, which
  no provider calls.
- **Rows that each service serves, a key created for one kind, hardware protection by default and permissions that
  follow the calls (chosen).**

## Consequences

- A host that encrypts to a key in Azure Key Vault or Google Cloud KMS uses an RSA-OAEP row: neither holds an
  `ECDH-ES` key.
- A host withholds the permissions of the members it never calls, such as creating and listing keys when it only uses
  keys an operator created.
- An AWS operator can condition `kms:ScheduleKeyDeletion` on the resource tag `<prefix>:deployment` (ADR-1574), so a
  host's identity schedules the deletion of its own deployment's keys only.
- A Google Cloud KMS hardware key is generated asynchronously, so reading its public half waits until the version is
  enabled.
- Smell: a provider call that this record does not list, a key created with more usages or operations than its row's
  kind, or a row of a kind its service lacks.

## References

- [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md)
  — decisions 12 to 14, split from it
- [NCodeGroup/identity ADR-1478](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1478-a-background-job-destroys-the-key-management-service-keys-that-no-stored-secret-names.md)
  — decision 10's permissions, split from it
- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) — the
  provider contract and its rows
- [ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md) —
  the provider packages
- [ADR-1574](1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md) — the tags,
  the labels and the group name
- `src/NCode.Jose.Secrets.AwsKms/AwsKmsRemoteKeyDescriptors.cs`,
  `src/NCode.Jose.Secrets.AzureKeyVault/AzureKeyVaultRemoteKeyDescriptors.cs` and
  `src/NCode.Jose.Secrets.GoogleCloudKms/GoogleCloudKmsRemoteKeyDescriptors.cs` — the rows
- `src/NCode.Jose.Secrets.AwsKms/AwsKmsRemoteKeyProvider.cs`,
  `src/NCode.Jose.Secrets.AzureKeyVault/AzureKeyVaultRemoteKeyProvider.cs` and
  `src/NCode.Jose.Secrets.GoogleCloudKms/GoogleCloudKmsRemoteKeyProvider.cs` — the calls
- [#32](https://github.com/NCodeGroup/Jose/issues/32) (this decision)
