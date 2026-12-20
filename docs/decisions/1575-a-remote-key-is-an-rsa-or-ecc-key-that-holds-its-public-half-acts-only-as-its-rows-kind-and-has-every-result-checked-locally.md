# 1575. A remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result checked locally

- **Status:** Moved to [NCodeGroup/Secrets ADR-1575](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

A key management service holds a key's private half and never releases it, and the key model reaches the key through
`IRemoteKeyProvider`
([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)). These
forces shape how the key model holds such a key:

- **The public half is enough locally.** An algorithm's compatibility check, JWK export and signature verification
  read only the public key, so a key that carries the service's `SubjectPublicKeyInfo` works with them as any public
  key does.
- **A row fixes what a key does.** Each row of a provider's mapping is one kind, signing, decryption or key agreement
  (ADR-1568 decision 5), and a service refuses a key created for one kind when it is asked for another.
- **A reference is not a secret.** A stored remote key is the text of its `RemoteKeyReference` and its public half, so
  it holds no private material to protect, and its integrity comes from checking what the service returns.
- **The service's answer is not trusted blindly.** A wrong key identifier, a tampered reference or a fault in the
  service can return a signature, a plaintext or a public key that the stored key does not match.
- **A remote call is asynchronous.** Signing and content-key unwrapping reach the service through the asynchronous
  seams of
  [ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md).

This record holds decisions 1, 2 and 5 of
[NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md),
and the stored reference of its decision 3, for the product's code, read at `v0.8.1` on 2026-12-06.

## Decision

**A remote key is an RSA or ECC key of the key model that holds the service's public half and a binding to its
provider, reference and row. It signs, decrypts or agrees only as its row's kind says, and every result the service
returns is checked locally against the public half before it is used.**

1. **Two remote key types.** `RemoteRsaSecretKey : RsaSecretKey, IRemoteSecretKey` and
   `RemoteEccSecretKey : EccSecretKey, IRemoteSecretKey`, internal to `NCode.Jose.Secrets`, hold the key's DER-encoded
   `SubjectPublicKeyInfo` and export it as an `RSA`, `ECDsa` or `ECDiffieHellman` public key, so compatibility checks,
   JWK export and verification treat them as any public key. `IRemoteSecretKey` exposes `Binding`
   (`RemoteKeyBinding { Provider, Reference, Algorithm }`), `SignAsync`, `DecryptAsync` and `DeriveSharedSecretAsync`.
2. **A key type opts in through its descriptor.** A key type whose keys a service can hold implements
   `IRemoteSecretKeyTypeDescriptor.CreateRemoteKey` on the key-type seam of
   [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md).
   The RSA and ECC descriptors implement it through `ISecretKeyFactory.CreateRsaRemote` and `CreateEccRemote`, and
   `IRemoteKeyResolver` refuses a secret type whose descriptor does not implement it with `RemoteKeyRefusedException`.
3. **The factory checks the public half against the row.** `CreateRsaRemote` throws `ArgumentException` for a row
   that neither signs nor decrypts, a row whose secret type is not `rsa`, or a public key whose size differs from the
   row's. `CreateEccRemote` throws it for a row that neither signs nor agrees, a secret type other than `ecc`, or a
   size or curve other than the row's. `IRemoteKeyResolver.CreateKey` turns those failures, and a public half that
   cannot be read, into `RemoteKeyRefusedException`, and gives the key the row's `use` and `alg`.
4. **A key acts only as its row's kind.** An RSA remote key signs or decrypts, and an ECC remote key signs or agrees.
   `SignAsync`, `DecryptAsync` and `DeriveSharedSecretAsync` throw `InvalidOperationException` for an algorithm other
   than the row's, for a row of another kind (`RemoteKeySigning`, `RemoteKeyDecryption`), for a decryption with an ECC
   key and for an agreement with an RSA key.
5. **The stored form is a reference.** A remote key's encoding is `SecretEncodings.Remote` (`remote`), whose value is
   the text form of its `RemoteKeyReference` (ADR-1568 decision 12). `SecretEncodings.IsUnprotected` is `true` for it,
   so it is stored without encryption: it names a key and holds no private material.
6. **Every remote result is checked locally.** `SignatureAlgorithm.SignAsync` checks a remote signature's length and
   verifies it with the key's public half, and throws `JoseException` for one that fails (ADR-1565 decision 1). A
   JWE's authentication tag authenticates the content key that a remote decryption or agreement yields, and a failed
   unwrap is handled as ADR-1565 decision 6 says. `IRemoteKeyProver.ProveAsync` proves that a key holds the private
   half of its public half: a signing key signs 32 random bytes, which `SignAsync` verifies, and an encryption key
   decrypts 32 random bytes encrypted to its public half as a compact JWE with `A256GCM`. A key that fails the proof is
   refused with `RemoteKeyRefusedException`. JWK export and verification never call the service.

## Options considered

- **A remote asymmetric key type beside the RSA and ECC keys.** Rejected: it would repeat the RSA and ECC behavior that
  the remote types inherit, and every check that reads an `RsaSecretKey` or an `EccSecretKey` would miss it.
- **Reading the public half from the service on each use.** Rejected: every signature would cost a second call, and
  JWK export and verification would depend on the service.
- **Returning the service's signature unverified.** Rejected: a wrong key or a tampered reference would issue
  signatures that no one can verify, found only by the relying party.
- **Encrypting the stored reference.** Rejected: it holds no secret, and integrity comes from the local checks.
- **A key that acts as any kind its service allows.** Rejected: the service refuses a key created for one kind when it
  is asked for another, and the row is the kind the caller chose.
- **RSA and ECC remote subtypes that hold the public half, act only as their row's kind and check every result locally
  (chosen).**

## Consequences

- A remote key verifies and exports through the same algorithms as a local key, and only signing, decryption and
  agreement call the service.
- A service that returns a wrong signature fails the signing call, not a relying party's verification.
- A key type that no service can hold is refused before any call.
- Each signature costs one call to the service and one local verification.
- Smell: code that reads a remote key's private material, a remote signature returned without verification, or a
  remote key type that derives from neither the RSA nor the ECC key.

## References

- [NCodeGroup/identity ADR-1471](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1471-a-tenants-signing-and-encryption-keys-can-be-held-in-a-key-management-service.md)
  — decisions 1, 2 and 5, and decision 3's stored reference, split from it
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the key-type seam
- [ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md) —
  the asynchronous seams and the verification of a remote signature
- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) — the
  provider contract, its rows and the reference's text form
- `src/NCode.Jose.Secrets/Keys/RemoteRsaSecretKey.cs` and `src/NCode.Jose.Secrets/Keys/RemoteEccSecretKey.cs` — the
  remote key types
- `src/NCode.Jose.Secrets/KeyMaterial/DefaultSecretKeyFactory.cs` — the factory's checks
- `src/NCode.Jose/DefaultRemoteKeyProver.cs` — the proof
- [#32](https://github.com/NCodeGroup/Jose/issues/32) (this decision)
