# 1740. A symmetric COSE_Key is read with its Base IV beside its secret key

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1409, 1737

## Context

[ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
decision 9 has `ICoseKeyConverter` handle public keys only, refusing a symmetric `COSE_Key` and a `Base IV` (key
label 5). [ADR-1737](1737-a-cose-partial-iv-makes-its-nonce-with-a-base-iv-the-callers-parameters-give.md) has a
`Partial IV` make its nonce with a Base IV that `CoseDecryptionParameters.BaseIv` and `CoseEncodingParameters.BaseIv`
give, keeps that refusal in its decision 4, and names a reader of symmetric `COSE_Key`s with their Base IV as
follow-up work in its option (a). [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §6.1 defines the `Symmetric`
key type (`kty` 4) with its key value `k` (label -1), and [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) §7.1
lets any `COSE_Key` carry a `Base IV`. `SecretKey`'s metadata, in the NCode.Secrets package family, has no slot for a
Base IV.

## Decision

**`ICoseKeyConverter.ReadSymmetricKey` reads one symmetric `COSE_Key` into a `CoseSymmetricKey`: the
`SymmetricSecretKey` its `k` holds and, beside it, the Base IV it carries.**

1. **Reading, amends ADR-1409 decision 9.** The `kty` must be the integer 4 and `k` a non-empty byte string. The `kid`
   becomes the key's `KeyId` through `CoseKeyIdentifiers`, and the `alg` the key's JOSE algorithm name, as
   `ReadPublicKey` reads them; an `alg` that names no registered algorithm fails with `unsupported_algorithm`. The
   `key_ops` set the key's use: sign, verify, MAC create and MAC verify make `sig`, and encrypt, decrypt, wrap key,
   unwrap key, derive key and derive bits make `enc`; an empty list, a list that mixes the two uses, and an unknown
   or non-integer operation are refused. A parameter of another label is ignored. Every other failure is
   `invalid_key`. The secret key comes from the registered `ISecretKeyFactory`.
2. **The Base IV, amends ADR-1737 decision 4.** A `Base IV` must be a non-empty byte string and is copied into
   `CoseSymmetricKey.BaseIv`; without one, that property is `null`. Its size is checked when a message's nonce is
   made with it, as ADR-1737 decision 2 says. The caller gives it as `CoseDecryptionParameters.BaseIv` or
   `CoseEncodingParameters.BaseIv`, so the serializer reads a Base IV only from its parameters.
3. **Public keys keep their reader.** `ReadPublicKey` and `ReadPublicKeySet` refuse a symmetric key and a `Base IV`,
   and the converter writes no symmetric key.

## Options considered

- **(a) A `CoseSymmetricKey` that pairs the secret key with its Base IV.** Chosen: it needs no change to NCode.Secrets
  and keeps the Base IV where ADR-1737's parameters take it.
- **(b) The Base IV in the secret key's metadata.** Rejected: `KeyMetadata` has no slot for it, and adding one is a
  change to another package family for a COSE-only parameter.
- **(c) Let `ReadPublicKey` return symmetric keys too.** Rejected: its contract is public keys only, and a reader of
  a `COSE_KeySet` would hand out secret key material that its contract keeps out.

## Consequences

- A party that keeps its symmetric key as a `COSE_Key` with a `Base IV` decrypts and encrypts messages with a
  `Partial IV` without carrying the Base IV on its own.
- `ICoseKeyConverter` gains a member, which an outside implementation of the interface must add.
- Smell: a symmetric key read through `ReadPublicKey`, a `Base IV` accepted on a public key, or a Base IV read into
  the serializer from anywhere but its parameters.

## References

- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) §3.1 and §7.1, and
  [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §6.1, read on 2026-12-29
- `src/NCode.Cose/Keys/DefaultCoseKeyConverter.cs`, `src/NCode.Cose.Abstractions/Keys/CoseSymmetricKey.cs`
- [#609](https://github.com/NCodeGroup/Jose/issues/609) (this decision)
