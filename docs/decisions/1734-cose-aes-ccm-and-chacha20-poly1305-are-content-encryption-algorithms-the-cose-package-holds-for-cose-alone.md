# 1734. COSE AES-CCM and ChaCha20/Poly1305 are content encryption algorithms the COSE package holds for COSE alone

- **Status:** Accepted
- **Date:** 2026-12-28
- **Deciders:** NCode Group
- **Amends:** 1409, 1691

## Context

[ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
binds every COSE algorithm to a JOSE algorithm (decision 4) and leaves AES-CCM and ChaCha20/Poly1305 unimplemented
(decision 10). [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053), read on 2026-12-28, registers AES-CCM as `10` to
`13` and `30` to `33` (§4.2) and ChaCha20/Poly1305 as `24` (§4.3); RFC 8392 Appendix A.5 and A.6 encrypt their CWTs
with AES-CCM-16-64-128. No JWE `enc` names either
([#155](https://github.com/NCodeGroup/Jose/issues/155)). .NET has `AesCcm` and `ChaCha20Poly1305`, each with an
`IsSupported` that depends on the platform ([#586](https://github.com/NCodeGroup/Jose/issues/586)).

## Decision

**The COSE package implements AES-CCM and ChaCha20/Poly1305 itself, internal to it and never in the JOSE algorithm
collection, and binds a COSE descriptor to one when no JOSE algorithm has its name.**

1. **Descriptors.** Each descriptor's `JoseAlgorithmName` is its COSE name, such as `AES-CCM-16-64-128`.
2. **Binding, amends ADR-1409 decision 4.** The catalog looks a content encryption descriptor up in the JOSE collection
   first, then among the COSE package's own algorithms the platform supports; a descriptor neither has is skipped.
3. **Defaults.** `AddCoseLibrary()` registers `30` to `33` and `24`. AES-CCM with a 64-bit tag, `10` to `13`, is
   registered by an application with `AddCoseAlgorithm`, as HMAC 256/64 is.
4. **Limits.** AES-CCM with a 13-byte nonce encrypts at most 65,535 bytes (RFC 9053 §4.2).
   The serializer fills each message's nonce with random bytes, as it does for AES-GCM. The AES-CCM algorithms with a
   7-byte nonce, `12`, `13`, `32` and `33`, keep their defaults, but their 56-bit nonce makes a collision under one key
   likely after about 2^28 messages and as probable as 2^-32 after about 2^12: `COSE_Encrypt0` under a long-lived key
   stays under that count, and `COSE_Encrypt` makes a fresh content key for each message. The guide and the
   algorithm's documentation say so.
5. **Implemented, amends ADR-1409 decision 10.** AES-CCM and ChaCha20/Poly1305 leave its list.
6. **Not on the page's list, amends ADR-1691 decision 5.** The tests' list of what the packages leave out no longer
   names AES-CCM or ChaCha20/Poly1305; the algorithms page lists AES-CCM with a 64-bit tag under "Registered by an
   application".

## Options considered

- **(a) Adding them to the JOSE algorithm collection.** Rejected: a JOSE consumer could select an algorithm no JOSE
  peer reads.
- **(b) Registering every AES-CCM by default.** Rejected: a 64-bit tag is short.
- **(c) Failing the catalog on a platform without them.** Rejected: the rest of COSE still works there.
- **(d) The package's own algorithms the catalog falls back to.** Chosen.

## Consequences

- `COSE_Encrypt0` and `COSE_Encrypt` encrypt and decrypt with AES-CCM and ChaCha20/Poly1305, and RFC 8392 Appendix A.6
  validates once an application registers AES-CCM-16-64-128.
- Smell: an AES-CCM or ChaCha20/Poly1305 in the JOSE collection, or a 64-bit-tag AES-CCM registered by default.

## References

- `src/NCode.Cose/Algorithms/ContentEncryption/CoseContentEncryptionAlgorithm.cs`
- [#586](https://github.com/NCodeGroup/Jose/issues/586), [#155](https://github.com/NCodeGroup/Jose/issues/155)
