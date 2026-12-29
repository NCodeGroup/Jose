# 1737. A COSE Partial IV makes its nonce with a Base IV the caller's parameters give

- **Status:** Accepted (amended by 1740, 1741)
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1409

## Context

[ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
refuses a `Partial IV` (header label 6) in decision 5, because it needs a Base IV that the product's keys do not carry,
and refuses a `COSE_Key` with a Base IV (key label 5) in decision 9. [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)
§3.1, read on 2026-12-29, makes a layer's nonce from its `Partial IV`: left-padded with zeros to the nonce's size and
XORed with the Context IV, the Base IV that §7.1 lets a `COSE_Key` carry. A layer carries an `IV` or a `Partial IV`,
never both. A sender that counts its messages under one key sends a short counter instead of a whole nonce, as OSCORE
(RFC 8613) and constrained devices do. The cose-wg `aes-gcm-examples/aes-gcm-05.json` and RFC 9052 Appendix C.4.2 carry
one.

The serializer decrypts with NCode.Secrets `SecretKey` objects, whose metadata has no slot for a Base IV, and
`ICoseKeyConverter` reads public keys alone, which carry none.

## Decision

**The caller's parameters give the Base IV, and a `Partial IV` makes the nonce of an encrypted body with it; the
keys stay as they are.**

1. **Reading, amends ADR-1409 decision 5.** A layer may carry a `Partial IV`, a byte string, in either bucket. A
   layer that carries both an `IV` and a `Partial IV` is refused with `invalid_header`. A lone `Partial IV` on a `COSE_Sign1`, `COSE_Sign`, `COSE_Mac0` or
   `COSE_Mac` layer is read and ignored by `Verify` and `Inspect`, as a lone `IV` is, which relaxes the refusal of ADR-1409
   decision 5 on purpose: RFC 9052 defines the parameter for every layer, and a verifier gains nothing by refusing
   what it never reads.
2. **Decrypting.** `CoseDecryptionParameters.BaseIv` gives the Base IV. The body of a `COSE_Encrypt0` or
   `COSE_Encrypt` with a `Partial IV` decrypts with the nonce §3.1 makes: the `Partial IV`, left-padded with zeros
   to the nonce size of the content encryption algorithm, XORed with the Base IV. Without a Base IV, with a Base IV
   of another size than the nonce, or with a `Partial IV` that is empty or longer than the nonce, the message fails
   with `invalid_header` before any key is tried. A body with an `IV` decrypts with it, whatever the Base IV. One
   parameters object holds one Base IV, so a party whose keys have different Base IVs decrypts with one parameters
   object for each.
3. **Encoding, amends ADR-1409 decisions 5 and 6.** `CoseEncodingParameters.BaseIv` and `PartialIv`, set together,
   have `EncodeEncrypt0` and `EncodeEncrypt` write the `Partial IV` in the body's unprotected bucket, write no `IV`
   and encrypt with the nonce decision 2 makes, drawing no random nonce. Either one alone, or sizes that make no
   nonce, is an `ArgumentException`, and so is either one given to `EncodeSign1Async`, `EncodeSignAsync`,
   `EncodeMac0` or `EncodeMac`. A caller's header that sets `IV` or `Partial IV` stays refused. The caller keeps each
   `Partial IV` unique under one key and Base IV.
4. **Keys, keeps ADR-1409 decision 9.** `ICoseKeyConverter` still refuses a `COSE_Key` with a Base IV.

## Options considered

- **(a) A Base IV on the key.** Rejected for now: `SecretKey`'s metadata, in the NCode.Secrets package family, has
  no slot for it, and the converter reads no symmetric key. Reading symmetric `COSE_Key`s with their Base IV is
  follow-up work, which can feed this decision's parameter.
- **(b) A Base IV for each key in the parameters.** Rejected: a key has no identity the parameters could match
  beyond its `kid`, and one parameters object for each Base IV serves the same parties.
- **(c) Keep refusing a `Partial IV`.** Rejected: RFC 9052 defines it for every encrypted layer, and its published
  examples could not be proven.

## Consequences

- `aes-gcm-05.json` and RFC 9052 Appendix C.4.2 decrypt and re-encode as published, and a sender can count its
  nonces instead of drawing them.
- A repeated `Partial IV` under one key and Base IV repeats the nonce, which breaks AES-GCM, AES-CCM and
  ChaCha20/Poly1305: the caller owns that count.
- NCode.Cwt gives no Base IV, so an encrypted CWT with a `Partial IV` still fails with `invalid_header`.
- Smell: a `Partial IV` accepted without a Base IV, a body read with both an `IV` and a `Partial IV`, or a Base IV
  or `Partial IV` that an encoder of a signed or MACed message accepts and ignores.

## References

- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) §3.1, §7.1 and Appendix C.4.2, read on 2026-12-29
- `src/NCode.Cose/Messages/CosePartialIv.cs`, `src/NCode.Cose/Messages/CoseHeaderPolicy.cs`,
  `src/NCode.Cose/DefaultCoseSerializer.Encrypt.cs`
- [#591](https://github.com/NCodeGroup/Jose/issues/591) (this decision)
