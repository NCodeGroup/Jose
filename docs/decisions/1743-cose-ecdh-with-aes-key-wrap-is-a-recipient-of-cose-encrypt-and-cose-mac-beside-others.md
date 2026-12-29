# 1743. COSE ECDH with AES key wrap is a recipient of COSE_Encrypt and COSE_Mac beside others

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1735, 1736, 1742

## Context

ADR-1736 lands the derivation of ECDH with AES key wrap (`-29` to `-34`, RFC 9053 §6.4.1) but not its recipients. ADR-1735 decision 3 lets only a direct ECDH recipient have a protected bucket, so
RFC 9052 Appendix C.5.4, whose first recipient is ECDH-ES + A128KW, fails with `invalid_header`. ADR-1742 keeps an
ECDH recipient the only one. RFC 9052 Appendices C.3.3 and C.5.4 and the cose-wg `ecdh-wrap-examples` publish such
messages.

## Decision

**An ECDH recipient with AES key wrap derives a key-encryption key and wraps a random content key, so it is a
recipient like AES key wrap's, beside others.**

1. **Descriptors.** `CoseAlgorithms.EcdhEsA128Kw`, `EcdhEsA192Kw`, `EcdhEsA256Kw`, `EcdhSsA128Kw`, `EcdhSsA192Kw` and
   `EcdhSsA256Kw` describe `-29` to `-34`, of class key distribution, over the `ECDH-*+HKDF-256+A*KW` algorithms
   ADR-1736 registers, and `AddCoseLibrary()` registers them. Amends ADR-1736 decision 4.
2. **Encoding and decoding.** The recipient carries `alg` in its protected bucket, its ephemeral key or its sender's
   static key as a direct ECDH recipient does, and the wrapped content key as its ciphertext. HKDF derives a key of
   the key wrap's size over a context that names the key wrap, and the JOSE AES key wrap wraps the message's random
   content key or MAC key under it. A reader derives the same key with each candidate key and unwraps; a candidate
   that fails is tried no further. It may sit beside other recipients that wrap a key. Amends ADR-1742 decision 4.
3. **Reading, amends ADR-1735 decision 3.** A recipient with a protected bucket is accepted when its `alg` is any
   ECDH algorithm with HKDF, `-25` to `-34`, so RFC 9052 Appendix C.5.4 verifies.
4. **Sender keys, amends ADR-1742 decision 2.** An ECDH-SS recipient with AES key wrap takes `CoseRecipient.SenderKey`
   and names it as a direct ECDH-SS recipient does; a reader finds it among `SenderKeys` the same way.
5. **No salt or nonce needed on read, amends ADR-1742 decision 3.** The writer still draws a PartyU nonce, but a
   reader accepts an ECDH-SS key-wrap recipient without a salt or a nonce, as every ECDH-SS file of
   `ecdh-wrap-examples` is: its key-encryption key only wraps a random content key, so repeating it is harmless.

## Options considered

- **(a) Keep C.5.4 refused.** Rejected: the package implements both its recipients.
- **(b) An ECDH key-wrap recipient as the only recipient.** Rejected: it wraps a content key, as AES key wrap does.
- **(d) The direct ECDH recipient's encoding with a derived key-encryption key and a wrap.** Chosen.

## Consequences

- `CoseAlgorithms` gains six public descriptors, a minor release.

## References

- [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §6.4.1, [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)
  Appendices C.3.3 and C.5.4, read on 2026-12-29
- `src/NCode.Cose/DefaultCoseSerializer.Ecdh.cs`, `src/NCode.Cose/Messages/CoseMessageReader.cs`
- [#607](https://github.com/NCodeGroup/Jose/issues/607) and [#588](https://github.com/NCodeGroup/Jose/issues/588)
