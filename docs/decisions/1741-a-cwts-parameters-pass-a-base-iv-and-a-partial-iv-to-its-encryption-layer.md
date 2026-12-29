# 1741. A CWT's parameters pass a Base IV and a Partial IV to its encryption layer

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1737

## Context

[ADR-1737](1737-a-cose-partial-iv-makes-its-nonce-with-a-base-iv-the-callers-parameters-give.md) makes the nonce of
an encrypted COSE body from its `Partial IV` (RFC 9052 §3.1) and a Base IV that the caller's `CoseDecryptionParameters`
or `CoseEncodingParameters` give, and its consequences say that NCode.Cwt gives no Base IV, so an encrypted CWT with a
`Partial IV` fails with `invalid_header`.
[ADR-1680](1680-a-cwt-is-encrypted-after-issuance-through-icwtissuer-encrypt-and-the-cwt-parameters-own-their-collections.md)
encrypts a CWT as one `COSE_Encrypt0` or `COSE_Encrypt` layer around its signed or MACed message, from
`CwtIssuanceParameters` or from the `CwtEncryptionParameters` of `ICwtIssuer.Encrypt`, and `DefaultCwtValidator`
decrypts that layer with the decryption keys of `CwtValidationParameters`. A sender that counts its tokens under one
key, as a constrained device does, could not issue them through NCode.Cwt, and a receiver could not validate them.

## Decision

**Each CWT parameters object that sets up the encryption layer carries its Base IV and Partial IV, and NCode.Cwt
passes them to the COSE serializer as they are.**

1. **Validation.** `CwtValidationParameters.DecryptionBaseIv` is the `CoseDecryptionParameters.BaseIv` that decrypts
   the token's encryption layer. `null`, the default, leaves a token with a `Partial IV` refused with
   `invalid_header` by the serializer, as ADR-1737 decision 2 says. A parameters object holds one Base IV.
2. **Issuance.** `CwtIssuanceParameters.EncryptionBaseIv` with `EncryptionPartialIv`, and
   `CwtEncryptionParameters.BaseIv` with `PartialIv`, are the `CoseEncodingParameters.BaseIv` and `PartialIv` of the
   encryption layer alone, never of the signed or MACed message it encloses. The serializer's rules for them hold, as
   ADR-1737 decision 3 says: both together and the Base IV the nonce size, else an `ArgumentException`.
3. **Refusal.** `ICwtIssuer.IssueAsync` refuses, with an `ArgumentException` naming `parameters`, a Base IV or
   Partial IV for a token that neither `EncryptionCredentials` nor `EncryptionRecipients` encrypts. `Encrypt` always
   encrypts, so it has no such case.

This amends ADR-1737's consequence for NCode.Cwt: an encrypted CWT with a `Partial IV` fails with `invalid_header`
only when its validation parameters give no Base IV.

## Options considered

- **Base IV and Partial IV properties on the CWT parameters (chosen).** They mirror the COSE parameters one for one,
  and the validator and issuer pass them through without logic of their own.
- **A Base IV read from the decryption key.** `SecretKey` has no slot for one, as ADR-1737 says.
- **A whole `CoseDecryptionParameters` in `CwtValidationParameters`.** It would repeat the algorithms, keys and
  critical headers the validator already maps, and let them disagree.
- **No change.** A sender that counts its nonces could not use NCode.Cwt.

## Consequences

- An encrypted CWT with a `Partial IV` issues, encrypts and validates through NCode.Cwt.
- The caller owns the count: one `Partial IV` used twice under one key and Base IV repeats the nonce, which breaks
  AES-GCM, AES-CCM and ChaCha20/Poly1305.
- Smell: a Base IV or `Partial IV` that the issuer accepts and ignores, or one that reaches the signed or MACed
  message inside the encryption layer.

## References

- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) §3.1, read on 2026-12-29
- `src/NCode.Cwt/Issuance/DefaultCwtIssuer.cs`, `src/NCode.Cwt/Validation/DefaultCwtValidator.cs`
- [#610](https://github.com/NCodeGroup/Jose/issues/610) (this decision)
