# 1582. A generated key returns its public half beside it, and only material without a secret is stored unencrypted

- **Status:** Moved to [NCodeGroup/Secrets ADR-1582](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1582-a-generated-key-returns-its-public-half-beside-it-and-only-material-without-a-secret-is-stored-unencrypted.md)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

A host stores the material the key model generates or imports and reads it back by its encoding
([ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)
decision 4). The key model protects private material in memory
([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)),
and a host's storage protects what it stores. These forces shape what a host stores and how:

- **A public read should touch no private material.** Reading a public key, such as for a JWK set, needs no private
  key, yet exporting the public half of a stored private key needs that key decrypted.
- **A generated key reveals its secret once, and its public half is data.** A generated symmetric key is revealed once
  ([ADR-1572](1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md)),
  while an asymmetric key keeps its private half and has a public half to hand out.
- **Some encodings hold no secret.** A public key, a certificate and a reference to a remote key
  ([ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)
  decision 5) name or describe a key and hold nothing to protect.
- **A verifier holds no key, yet it is not harmless.** It cannot be read back into its secret, but whoever reads it can
  guess a low-entropy secret offline.

This record holds, for the product's code, the stored public key of
[NCodeGroup/identity ADR-1268](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1268-an-asymmetric-secrets-public-key-is-stored-beside-it-and-read-without-its-private-key.md),
decision 5 of
[NCodeGroup/identity ADR-1235](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1235-stored-secrets-and-grant-payloads-are-protected-by-a-key-hierarchy-under-an-external-root-key.md)
and the encrypted verifier of
[NCodeGroup/identity ADR-1391](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1391-a-client-secret-is-a-one-way-verifier-unless-its-method-keys-from-its-utf-8-octets.md),
read at `v0.8.1` on 2026-12-06.

## Decision

**The descriptor that generates a key returns its public half beside it, so a host stores it next to the protected
private key and reads public data without private material. A host stores without encryption only an encoding that
holds no secret, a public key, a certificate or a remote reference, and every other encoding, a verifier included,
encrypted.**

1. **The generating descriptor returns the public half.** `GeneratedSecretKeyMaterial.PublicKey` is a
   `required string?`: the base64url `SubjectPublicKeyInfo` DER of the generated key's public half, or `null` for a key
   without one, which is every symmetric key. The descriptor that generates the key sets it, because only it holds the
   unprotected key, and `required` makes every descriptor, a contributed one included, decide. A host stores it beside
   the protected private key, so a read of the public half needs no protector and no private material. A remote key's
   public half comes from its service
   ([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)
   decision 1).
2. **Only material without a secret is stored unencrypted.** `SecretEncodings.IsUnprotected` holds for `spki` and
   `x509`, which `IsPublic` names, and for `remote` (ADR-1575 decision 5). Every other encoding, `symmetric_raw`,
   `pkcs8` and `verifier`, holds a secret, and a host stores it encrypted. A verifier (ADR-1560 decision 4) is no key
   material and cannot be read back into its secret, yet it is stored encrypted, because a verifier of a low-entropy
   secret lets whoever reads it guess the secret offline.
3. **The key model classifies, and the host encrypts.** The key model stores nothing: `SecretEncodings` says what each
   encoding holds, and a host's storage protects it. The key model's own protection of private material in memory is
   ADR-1540's.

## Options considered

- **Exporting the public half from the private key on each read.** Rejected: every public read would decrypt a private
  key.
- **Storing every encoding encrypted.** Rejected: a public key, a certificate or a reference holds no secret, and every
  public read would load a key.
- **Storing a verifier unencrypted because it holds no key.** Rejected: it allows offline guessing of the secret it
  verifies.
- **The public half beside the key, and encryption for every encoding `IsUnprotected` does not name (chosen).**

## Consequences

- A host reads public keys without a protector.
- A contributed key type's descriptor sets `PublicKey` for every key it generates.
- An encoding added to `SecretEncodings` is stored encrypted unless `IsUnprotected` names it.
- Smell: code that decrypts a private key to export its public half, or that stores a `pkcs8`, `symmetric_raw` or
  `verifier` value without encryption.

## References

- [NCodeGroup/identity ADR-1268](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1268-an-asymmetric-secrets-public-key-is-stored-beside-it-and-read-without-its-private-key.md)
  — the stored public key, split from it
- [NCodeGroup/identity ADR-1235](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1235-stored-secrets-and-grant-payloads-are-protected-by-a-key-hierarchy-under-an-external-root-key.md)
  — decision 5, split from it
- [NCodeGroup/identity ADR-1391](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1391-a-client-secret-is-a-one-way-verifier-unless-its-method-keys-from-its-utf-8-octets.md)
  — the encrypted verifier, split from it
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — the protection of private material in memory
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the stored encodings
- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) — a
  remote key's public half
- [ADR-1572](1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md):
  A generated symmetric key is revealed once as base64url text in a Secret that its caller disposes
  — the one-time reveal of a symmetric key
- [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  A remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally
  — the remote reference's encoding
- `src/NCode.Jose.Secrets.Abstractions/SecretEncodings.cs` — the encodings
- [#52](https://github.com/NCodeGroup/Jose/issues/52) (this decision)
