# 1560. A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding

- **Status:** Moved to [NCodeGroup/Secrets ADR-1560](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

A key type of the key model, `symmetric`, `rsa`, `ecc` or `akp` (`SecretKeyTypes`) or the EdDSA package's `okp`, is
generated, imported from public material, read back from stored bytes, and exported as a JSON Web Key and a
SubjectPublicKeyInfo (SPKI) PEM. When each of those operations has a seam of its own, a key type a package adds touches
several unrelated places, and a type that one of them does not know is generated but cannot be read back. One strategy
registry per operation repeats the role of the catalog that says which key types exist and what each can do.

Stored key material has two independent facts. The key's family says what the key is; its encoding says how the bytes
decode: a PKCS#8 private key, an SPKI public key or an X.509 certificate. One discriminator cannot carry both, and a
certificate holds an `rsa` or `ecc` key rather than being a key type of its own.

A key that holds only its public half verifies and cannot sign. A public-key contract over `AsymmetricAlgorithm` fits
the RSA and ECDSA families alone and leaves out Edwards-curve and ML-DSA keys, which the platform exposes only as SPKI
and PKCS#8 DER.

This record holds the key-model decisions of
[NCodeGroup/identity ADR-1067](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1067-secret-key-types-form-one-catalog-and-authenticated-management-callers-discover-the-deployments-capabilities.md)
(decision 3) and
[NCodeGroup/identity ADR-1104](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1104-a-key-type-is-one-registered-descriptor-and-public-keys-are-imported-and-stored-by-encoding.md)
(decisions 1, 3 to 6 and 9), read at `v0.7.4` on 2026-12-05.

## Decision

**A key type is one registered `ISecretKeyTypeDescriptor`, and `ISecretKeyTypeCatalog` is the one place key types are
described. Stored key material names its encoding, independent of its key type, and a key's public half is written as
SPKI through a buffer writer.**

1. **The descriptor is a key type's one extension seam.** `ISecretKeyTypeDescriptor` declares `KeyType`,
   `KeyClrType`, `JwkKeyType`, `IsAsymmetric`, `SupportsPublicKeyExport`, `PublicKeyImportFormats`,
   `ValidateGeneration`, `GenerateKeyMaterial`, `ImportPublicKeyMaterial`, `DeserializeKeyMaterial` and
   `ExportPublicKey`, which exports the public JSON Web Key and the SPKI PEM. `ImportPublicKeyMaterial` takes public
   material only and refuses material that carries a private key. Registering one descriptor adds a key type end to
   end: generation, public import, reading stored material and public export. No generator, serializer or converter
   switches on a key type.
2. **Key types form one catalog.** The descriptors are a strategy collection registered with `TryAddEnumerable`
   ([ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md)).
   `ISecretKeyTypeCatalog` indexes them by key type (`TryGet`) and by JSON Web Key `kty` (`TryGetByJwkKeyType`), and
   refuses two key types with one `kty`. A consumer that lists or selects key types reads the catalog, so a key type a
   package registers reaches it without any other edit, and no consumer keeps a list of key types of its own.
3. **The extension bases are public.** `SecretKeyTypeDescriptor` is a public abstract base with no constructor
   dependencies, so a key type that builds its own `SecretKey` derives from it. `AsymmetricSecretKeyTypeDescriptor` is
   a public abstract base that takes `ISecretKeyFactory` and supplies the JWK, PEM and certificate import and the
   PKCS#8, SPKI and X.509 read dispatch that the RSA and ECC descriptors share. `ISecretKeyFactory` is a low-level
   primitive for the built-in families, not the extension seam.
4. **`SecretEncodings` says how stored bytes decode.** It names `symmetric_raw`, `pkcs8`, `spki`, `x509`, `verifier`
   (a one-way verifier of a shared secret) and `remote` (a reference to a key that a key management service holds),
   independent of the key type. `IsPublic`, `IsRemote`, `IsUnprotected` and `IsVerifier` classify an encoding. A
   descriptor returns the encoding with the material it generates or imports (`GeneratedSecretKeyMaterial` and
   `ImportedSecretKeyMaterial`, each with `SecretEncoding`), and `DeserializeKeyMaterial` takes it back, so material is
   read by its key type and its encoding together. A certificate is an `rsa` or `ecc` key with the `x509` encoding.
5. **Verify-only keys hold only the SPKI.** `ISecretKeyFactory.CreateRsaPublicKey`, `CreateRsaSpki`,
   `CreateEccPublicKey` and `CreateEccSpki` build `RsaSecretKey` and `EccSecretKey` keys that hold only the public
   half, verify unchanged and cannot sign, and `Create(KeyMetadata, X509Certificate2)` builds one for a certificate
   without a private key.
6. **The asymmetric base holds the shared state, and its public primitive is a buffer writer.** `AsymmetricSecretKey`
   holds `Metadata`, `KeySizeBits` and the optional certificate (`HasCertificate`, `ExportCertificate`). Its universal
   public primitive is
   `ExportSubjectPublicKeyInfo<TWriter>(ref TWriter) where TWriter : IBufferWriter<byte>, allows ref struct`, not
   `AsymmetricAlgorithm`, so Edwards-curve and ML-DSA keys fit, and `ExportSubjectPublicKeyInfoPem()` writes through a
   non-sensitive `BufferFactory` writer. Operations stay on the algorithms, and
   `RsaSecretKey.ExportRSA()` and `EccSecretKey.ExportECDsa()` are the family accessors they use.
7. **Import formats are an open vocabulary.** `SecretKeyImportFormats` names `jwk`, `pem` and `certificate`, compared
   ordinally ([ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)). Each descriptor declares its own
   `PublicKeyImportFormats`: `rsa` and `ecc` accept all three, `okp` and `akp` accept `jwk` and `pem`, and `symmetric`
   accepts none. `ImportPublicKeyMaterial` refuses a format outside the list with an `ArgumentException` and throws
   `NotSupportedException` for a key type whose list is empty. A caller that needs a key type's JSON Web Key form, such
   as the `ECDH-ES` `epk` reader and the DPoP proof's key, checks that its list holds `jwk`.

## Options considered

- **Per-type lists in the generator, the serializer, the converter and every consumer.** Rejected: each copy drifts
  from the others, and a consumer cannot discover what the key model holds.
- **A JWK-converter registry or a serializer switch beside the descriptor.** Rejected: each repeats the descriptor's
  role and adds a seam to touch for every key type.
- **Public-ness in the key type** (`rsa-public`, `ecc-public`). Rejected: it splits the key-type taxonomy and forks the
  mapping from a type to a key class, and public versus private is independent of the family.
- **Trying SPKI, then PKCS#8, to detect the stored form.** Rejected: it relies on exceptions for control flow and
  leaves the stored form ambiguous; a named encoding is unambiguous.
- **A separate public-key class hierarchy.** Rejected: verify-only keys of the private-capable classes share the
  verification code and the metadata.
- **`AsymmetricAlgorithm` as the base primitive.** Rejected: it cannot hold Edwards-curve or ML-DSA keys.
- **One descriptor per key type in one catalog, a named encoding, public-only import and an SPKI buffer-writer
  primitive (chosen).**

## Consequences

- A package adds a key type by registering one descriptor, as the EdDSA package adds `okp`, and nothing else changes;
  the bases supply the shared import, read and export dispatch.
- Material is read back by its key type and its encoding, so a stored public key and a stored private key of one
  family are never confused.
- Public import is a deterministic operation over supplied bytes: it makes no outbound request and takes no private or
  symmetric material.
- Smell: a `switch` over key types outside a descriptor, a key-type list kept outside the catalog, or a public-key
  contract typed as `AsymmetricAlgorithm`.

## References

- [NCodeGroup/identity ADR-1067](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1067-secret-key-types-form-one-catalog-and-authenticated-management-callers-discover-the-deployments-capabilities.md)
  — decision 3, the key-type catalog, split from it
- [NCodeGroup/identity ADR-1104](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1104-a-key-type-is-one-registered-descriptor-and-public-keys-are-imported-and-stored-by-encoding.md)
  — decisions 1, 3 to 6 and 9, split from it
- [ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md) — the
  strategy collection the descriptors register into
- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) — open vocabularies
- `src/NCode.Jose.Secrets.Abstractions/KeyTypes/ISecretKeyTypeDescriptor.cs` and `ISecretKeyTypeCatalog.cs`
- `src/NCode.Jose.Secrets.Abstractions/SecretEncodings.cs` and `KeyMaterial/SecretKeyImportFormats.cs`
- `src/NCode.Jose.Secrets/KeyTypes/SecretKeyTypeDescriptor.cs` and `AsymmetricSecretKeyTypeDescriptor.cs`
- [#16](https://github.com/NCodeGroup/Jose/issues/16) (this decision)
