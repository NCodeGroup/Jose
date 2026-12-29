# Specification Examples

The examples RFC 9052, RFC 8392 and the [cose-wg Examples](https://github.com/cose-wg/Examples) repository publish,
which the tests in this folder and in `tests/NCode.Cwt.Tests/SpecificationExamples` check the NCode.Cose and NCode.Cwt
packages against. RFC 9053 publishes no example of its own: the cose-wg Examples repository holds the examples of its
algorithms.

The published messages and keys are constants of `CoseVectors`, in `tests/NCode.Cose.Tests/CoseVectors.cs`, and the
CWTs of RFC 8392 Appendix A are constants of `CwtVectors`, in `tests/NCode.Cwt.Tests/CwtVectors.cs`, each the published
bytes in upper-case hexadecimal. They stay in C#, not in data files: the fuzz harness in `tests/NCode.Jose.Fuzz` seeds
its `cose` target with every constant of `CoseVectors.cs`
([ADR-1692](../../../docs/decisions/1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)
decision 4), so each example added there is a seed too. The cose-wg examples are those of commit
[`53c9d63`](https://github.com/cose-wg/Examples/tree/53c9d634333bb4f529d78f5980fffa2667ee2c12), which its licence
places in the public domain; `SpecificationExampleKeys` creates their keys from the key material their files give.

Each message whose algorithms the packages implement verifies or decrypts as published with the key it names. Each
example the packages refuse, a failure example the repository marks `"fail": true` or one whose shape the packages don't
accept, fails with the failure code the tests name. Where the algorithm is deterministic, producing the message again
gives the published bytes: HMAC, EdDSA, AES-GCM, AES-CCM and ChaCha20/Poly1305 with the published nonce and AES key wrap
with the published content key. ECDH-ES with AES key wrap gives them with the published content key, IV and ephemeral
key, which a test seam puts in place of a fresh one, and C.3.3's ECDH-SS with AES key wrap with its content key, IV and
nonce; in both, the recipient's header map is written in the deterministic order of RFC 8949 §4.2.1, which the tests
apply to the published bytes. An ECDH-SS file of AES key wrap gives every byte but two: the packages add a PartyU nonce,
which the file lacks, and that nonce changes the wrapped content key. ECDSA, RSASSA-PSS and RSAES-OAEP draw a random
value no test can fix, so their examples only verify or decrypt.

## Sources

- [RFC 9052 Appendix C](https://www.rfc-editor.org/rfc/rfc9052#appendix-C), whose bytes the cose-wg `RFC8152` folder
  holds under RFC 8152's numbers: RFC 9052's C.1.3 is `Appendix_C_1_4.json` and its C.3.3 is `Appendix_C_3_4.json`,
  and RFC 8152's C.1.3 and C.3.3, `Appendix_C_1_3.json` and `Appendix_C_3_3.json`, are dropped from RFC 9052:
  - C.1.1, C.1.2 and C.1.3: `Rfc9052C11Sign`, `Rfc9052C12MultipleSigners` and `Rfc9052C13Criticality`, in
    `SignSpecificationExampleTests`, from `RFC8152/Appendix_C_1_1.json`, `Appendix_C_1_2.json` and
    `Appendix_C_1_4.json`.
  - C.2.1: `Rfc9052C21Sign1`, in `Sign1SpecificationExampleTests`, from `RFC8152/Appendix_C_2_1.json`.
  - C.3.1: `Rfc9052C31Encrypt`, in `EcdhSpecificationExampleTests`, from `RFC8152/Appendix_C_3_1.json`.
  - C.3.3: `Rfc9052C33Encrypt`, in `EcdhWrapSpecificationExampleTests`, from `RFC8152/Appendix_C_3_4.json`, with its
    external data and the sender key it names by key id, and written again from its content key, IV and nonce.
  - C.4.1: `Rfc9052C41Encrypt0`, in `AeadSpecificationExampleTests`, from `RFC8152/Appendix_C_4_1.json`, with the key
    `our-secret2`.
  - C.4.2: `Rfc9052C42Encrypt0`, in `PartialIvSpecificationExampleTests`, from `RFC8152/Appendix_C_4_2.json`, with
    the Base IV its unsent IV holds.
  - C.5.2: `Rfc9052C52Mac`, in `EcdhSpecificationExampleTests`, from `RFC8152/Appendix_C_5_2.json`, verified and
    written again from its nonce.
  - C.5.4: `Rfc9052C54MultiRecipientMac`, from `RFC8152/Appendix_C_5_4.json`, verified through its A256KW recipient,
    in `MacSpecificationExampleTests`, and through its ECDH-ES + A128KW recipient, in
    `EcdhWrapSpecificationExampleTests`. It isn't written again: its ECDH-ES recipient carries its ephemeral key as a
    compressed point and its A256KW recipient an unprotected `alg`, and the packages write neither.
  - C.7.1 and C.7.2: `Rfc9052C71PublicKeySet` and `Rfc9052C72PrivateKeySet`, in `KeySpecificationExampleTests`. The
    RFC gives them in diagnostic notation alone, so each is encoded from it, in the order it lists each map's labels,
    to the 481 and 816 bytes the RFC gives as their sizes.
- [RFC 8392 Appendix A](https://www.rfc-editor.org/rfc/rfc8392#appendix-A):
  - A.1: `ClaimsA1`, the claims set the signed and MACed examples carry.
  - A.2.1, A.2.2 and A.2.3: `Rfc8392A21Key`, `Rfc8392A22Key` and `Rfc8392A23Key`, in `KeySpecificationExampleTests`.
  - A.3, A.4 and A.7, as the RFC gives them: `Rfc8392A3SignedCwt`, `Rfc8392A4MacedCwt` and `Rfc8392A7MacedCwt` of
    `CwtVectors`, in `CwtSpecificationExampleTests`.
  - A.3, A.4 and A.7 as the cose-wg `CWT` folder gives them, without the `kid` of their unprotected bucket and A.4
    without its CWT tag: `V14SignedCwt`, `V15MacedCwt` and `V16MacedCwtFloat`, in `CoseSign1Tests` and
    `CoseMac0Tests`, and `SignedCwt` and `MacedCwt` of `CwtVectors`, in `DefaultCwtValidatorTests`.
  - A.5 and A.6, as the RFC gives them: `Rfc8392A5EncryptedCwt` and `Rfc8392A6SignedEncryptedCwt` of `CwtVectors`, in
    `CwtSpecificationExampleTests`. Both decrypt, and A.6 validates.
- [RFC 9338 Appendix A](https://www.rfc-editor.org/rfc/rfc9338#appendix-A): A.1.1, A.2.1, A.3.1, A.4.1, A.5.1 and
  A.6.1, as `CountersignedSign`, `CountersignedSign1`, `CountersignedEncrypt`, `CountersignedEncrypt0`,
  `CountersignedMac` and `CountersignedMac0`, in `CoseCountersignatureVerifyTests` and `CoseCountersignTests`; A.3.1
  decrypts in `EcdhSpecificationExampleTests` too.
- The cose-wg Examples repository:
  - `ecdsa-examples`: `ecdsa-01.json` as `V4Sign`, in `CoseSignTests`; `ecdsa-02.json`, `ecdsa-03.json` and
    `ecdsa-04.json` as `CoseWgEcdsa02` to `CoseWgEcdsa04`, in `SignSpecificationExampleTests`; and `ecdsa-sig-01.json`
    to `ecdsa-sig-04.json` as `CoseWgEcdsaSig01` to `CoseWgEcdsaSig04`, in `Sign1SpecificationExampleTests`.
  - `eddsa-examples`: `eddsa-01.json` as `SignForCountersignature`, in `CoseCountersignTests`; `eddsa-02.json` as
    `CoseWgEddsa02`, in `SignSpecificationExampleTests`; `eddsa-sig-01.json` as `V5EdDsa`, in `CoseSign1Tests`; and
    `eddsa-sig-02.json` as `CoseWgEddsaSig02`, in `Sign1SpecificationExampleTests`.
  - `rsa-pss-examples`: `rsa-pss-01.json` as `V6RsaPss`, in `CoseSignTests`, and `rsa-pss-02.json` and
    `rsa-pss-03.json` as `CoseWgRsaPss02` and `CoseWgRsaPss03`, in `SignSpecificationExampleTests`.
  - `sign1-tests`: `sign-pass-01.json` to `sign-pass-03.json` as `V1UnprotectedAlgorithm`, `V2Sign1ExternalAad` and
    `V3Untagged`, and `sign-fail-01.json`, `sign-fail-02.json`, `sign-fail-03.json` and `sign-fail-06.json` as
    `V17UnknownTag` to `V20AddedProtectedHeader`, in `CoseSign1Tests`; `sign-fail-04.json` and `sign-fail-07.json` as
    `CoseWgSign1Fail04` and `CoseWgSign1Fail07`, in `Sign1SpecificationExampleTests`.
  - `sign-tests`: `ecdsa-01.json`, the bytes of `V4Sign`; `sign-pass-01.json` to `sign-pass-03.json` and
    `sign-fail-01.json` to `sign-fail-07.json` as `CoseWgSignPass01` to `CoseWgSignPass03` and `CoseWgSignFail01` to
    `CoseWgSignFail07`, in `SignSpecificationExampleTests`.
  - `x509-examples`: `signed-01.json` to `signed-05.json` as `CoseWgX509Signed01` to `CoseWgX509Signed05`, in
    `X509SpecificationExampleTests`. Each verifies with the public key its certificates hold; the certificates
    themselves chain to the repository's sample authority, which no test trusts.
  - `hmac-examples`: `HMac-01.json`, `HMac-04.json` and `HMac-05.json` as `V8Mac`, `V10MacChangedTag` and
    `V9MacTruncated`, in `CoseMacTests`; `HMac-02.json` and `HMac-03.json` as `CoseWgHmac02` and `CoseWgHmac03`, in
    `MacSpecificationExampleTests`; `HMac-enc-01.json` as `V7Mac0`, in `CoseMac0Tests`; and `HMac-enc-02.json` to
    `HMac-enc-05.json` as `CoseWgHmacEnc02` to `CoseWgHmacEnc05`, in `Mac0SpecificationExampleTests`.
  - `mac0-tests`: `HMac-01.json`, the bytes of `V7Mac0`; `mac-fail-01.json` as `V21Mac0UnknownTag`, in
    `CoseMac0Tests`; `mac-fail-02.json`, the bytes of `CoseWgHmacEnc04`; and `mac-fail-03.json`, `mac-fail-04.json`,
    `mac-fail-06.json`, `mac-fail-07.json` and `mac-pass-01.json` to `mac-pass-03.json` as `CoseWgMac0Fail03` to
    `CoseWgMac0Pass03`, in `Mac0SpecificationExampleTests`.
  - `mac-tests`: `HMac-01.json` and `mac-fail-02.json`, the bytes of `V8Mac` and `V10MacChangedTag`; and
    `mac-fail-01.json`, `mac-fail-03.json`, `mac-fail-04.json`, `mac-fail-06.json`, `mac-fail-07.json` and
    `mac-pass-01.json` to `mac-pass-03.json` as `CoseWgMacFail01` to `CoseWgMacPass03`, in
    `MacSpecificationExampleTests`.
  - `aes-wrap-examples`: `aes-wrap-128-03.json`, `aes-wrap-192-03.json` and `aes-wrap-256-03.json` as
    `CoseWgAesWrap12803`, `CoseWgAesWrap19203` and `CoseWgAesWrap25603`, in `MacSpecificationExampleTests`;
    `aes-wrap-128-04.json` as `V13EncryptKeyWrap`, in `CoseEncryptTests`; and `aes-wrap-128-05.json`,
    `aes-wrap-192-04.json`, `aes-wrap-192-05.json`, `aes-wrap-256-04.json` and `aes-wrap-256-05.json` as
    `CoseWgAesWrap12805` to `CoseWgAesWrap25605`, in `EncryptSpecificationExampleTests`.
  - `aes-gcm-examples`: `aes-gcm-01.json` and `aes-gcm-enc-01.json` as `V12Encrypt` and `V11Encrypt0`, in
    `CoseEncryptTests` and `CoseEncrypt0Tests`; `aes-gcm-02.json` to `aes-gcm-05.json` as `CoseWgAesGcm02` to
    `CoseWgAesGcm05`, in `EncryptSpecificationExampleTests`, `aes-gcm-05.json` with its Base IV in
    `PartialIvSpecificationExampleTests` too; and `aes-gcm-enc-02.json` to `aes-gcm-enc-04.json` as
    `CoseWgAesGcmEnc02` to `CoseWgAesGcmEnc04`, in `Encrypt0SpecificationExampleTests`. `aes-gcm-02.json` and
    `aes-gcm-03.json` name the recipient keys `sec-48` and `sec-64` while their files give the keys `sec-192` and
    `sec-256`, so the tests give each key the identifier its message names.
  - `encrypted-tests`: `aes-gcm-01.json` and `enc-fail-02.json`, the bytes of `V11Encrypt0` and `CoseWgAesGcmEnc04`;
    `enc-fail-01.json` as `V22Encrypt0UnknownTag`, in `CoseEncrypt0Tests`; and `enc-fail-03.json`, `enc-fail-04.json`,
    `enc-fail-06.json`, `enc-fail-07.json` and `enc-pass-01.json` to `enc-pass-03.json` as `CoseWgEncFail03` to
    `CoseWgEncPass03`, in `Encrypt0SpecificationExampleTests`.
  - `enveloped-tests`: `aes-gcm-01.json` and `env-fail-02.json`, the bytes of `V12Encrypt` and `CoseWgAesGcm04`; and
    `env-fail-01.json`, `env-fail-03.json`, `env-fail-04.json`, `env-fail-06.json`, `env-fail-07.json` and
    `env-pass-01.json` to `env-pass-03.json` as `CoseWgEnvFail01` to `CoseWgEnvPass03`, in
    `EncryptSpecificationExampleTests`.
  - The failure examples of `sign1-tests`, `sign-tests`, `mac0-tests`, `mac-tests`, `encrypted-tests` and
    `enveloped-tests` skip the number 05: no folder has a `sign-fail-05.json`, `mac-fail-05.json`, `enc-fail-05.json`
    or `env-fail-05.json`.
  - `rsa-oaep-examples`: `ps-128gcm-01.json`, `ps256-128gcm-01.json` and `ps512-256gcm-01.json` as
    `CoseWgRsaOaepSha1`, `CoseWgRsaOaepSha256` and `CoseWgRsaOaepSha512`, in `EncryptSpecificationExampleTests`.
  - `aes-ccm-examples` and `chacha-poly-examples`: `aes-ccm-enc-01.json` to `aes-ccm-enc-08.json` and
    `chacha-poly-enc-01.json` as `CoseWgAesCcmEnc01` to `CoseWgAesCcmEnc08` and `CoseWgChaChaPolyEnc01`, and
    `aes-ccm-01.json` to `aes-ccm-08.json` and `chacha-poly-01.json` as `CoseWgAesCcm01` to `CoseWgAesCcm08` and
    `CoseWgChaChaPoly01`, in `AeadSpecificationExampleTests`. `aes-ccm-05.json` to `aes-ccm-08.json` name the
    recipient key `our-secret` while their files give the key `sec-256`, so the tests give it the identifier its
    message names, and a key of the other AES size fails with `key_not_found`.
  - `ecdh-direct-examples`: every file, `p256-hkdf-256-01.json` to `p521-ss-hkdf-512-03.json`, as
    `CoseWgP256Hkdf25601` to `CoseWgP521SsHkdf51203`, in `EcdhSpecificationExampleTests`. The `-01` and `-02` files
    are `COSE_Encrypt` and decrypt; the `-03` files are `COSE_Mac` and verify. Each ECDH-SS file carries its sender's
    static key whole, so it decrypts or verifies with no sender key, and `p256-ss-hkdf-512-02.json` names ECDH-SS +
    HKDF-256, not HKDF-512. The P-521 files name the recipient key `meriadoc.brandybuck@buckland.example` while their
    files give the P-521 key `bilbo.baggins@hobbiton.example`, so the tests give that key the identifier its message
    names.
  - `ecdh-wrap-examples`: every file, `p256-wrap-128-01.json` to `p521-ss-wrap-256-03.json`, as `CoseWgP256Wrap12801` to
    `CoseWgP521SsWrap25603`, in `EcdhWrapSpecificationExampleTests`. The `-01` and `-02` files are `COSE_Encrypt` and
    decrypt; the `-03` files are `COSE_Mac` and verify. Each ECDH-SS file carries its sender's static key whole, and the
    P-521 files name the recipient key `meriadoc.brandybuck@buckland.example`, as the `ecdh-direct-examples` ones do.
    Each ECDH-ES file is written again from the content key, IV and ephemeral key its `rng_stream` publishes. Each
    ECDH-SS file is written again from the content key and IV its `rng_stream` publishes and the sender key it carries,
    and matches in every byte but two parts: the packages add a PartyU nonce to each ECDH-SS recipient that has neither
    a nonce nor a salt (ADR-1743 decision 5), which the file lacks, and that nonce changes the key-encryption key, so
    the wrapped content key differs (ADR-1747).
  - `X25519-tests`: `x25519-hkdf-256-direct.json` and `x25519-ss-hkdf-256-direct.json` as `CoseWgX25519HkdfDirect`
    and `CoseWgX25519SsHkdfDirect`, in `EcdhSpecificationExampleTests`. The second names its sender's static key
    `X25519-alice` by its key id, so it decrypts with that sender key and fails with `decryption_failed` without it.
  - `CWT`: `A_3.json`, `A_4.json` and `A_7.json`, the RFC 8392 examples above.

## Refused

These examples run, and fail with the failure code their test names, because the packages refuse their shape:

- An `alg` outside the protected bucket: `sign1-tests/sign-pass-01.json`, `mac0-tests/mac-pass-01.json` to
  `mac-pass-03.json`, `mac-tests/mac-pass-01.json` to `mac-pass-03.json`, `encrypted-tests/enc-pass-01.json` and
  `enc-pass-03.json`, and `enveloped-tests/env-pass-01.json` and `env-pass-03.json` fail with `unprotected_algorithm`,
  since `alg` must be protected
  ([ADR-1409](../../../docs/decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
  decision 5).
- A Partial IV without a Base IV: `aes-gcm-examples/aes-gcm-05.json` fails with `invalid_header` when the parameters
  give no Base IV (ADR-1737 decision 2); `PartialIvSpecificationExampleTests` decrypts it with its Base IV.
- ES512 with a P-256 key: `ecdsa-examples/ecdsa-04.json` and `ecdsa-sig-04.json` fail with `key_not_found`, since the
  JOSE ES512 that ES512 is bound to takes P-521 keys alone (RFC 7518 §3.4).
- A `kid` written as text: `x509-examples/signed-01.json` and `signed-02.json` fail with `invalid_header`, since a
  `kid` is a byte string (RFC 9052 §3.1).
- A symmetric key whose algorithm is AES-CCM-16-64-128: RFC 8392 Appendix A.2.1 and A.2.2 fail with
  `unsupported_algorithm`, since `AddCoseLibrary()` registers no AES-CCM with a 64-bit tag (ADR-1734).
  A.2.2 names HMAC 256/64 in its diagnostic notation, while its bytes name AES-CCM-16-64-128
  ([RFC 8392 Erratum 8655](https://www.rfc-editor.org/errata/eid8655)).
- Private key material: RFC 8392 Appendix A.2.3 and RFC 9052 Appendix C.7.2 fail with `invalid_key`, since the key
  converter reads public keys alone (ADR-1409 decision 9).

## Skipped

- Algorithms the packages don't implement
  ([ADR-1409](../../../docs/decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
  decision 4):
  - AES-CBC-MAC: every file of `cbc-mac-examples`, `aes-wrap-examples/aes-wrap-128-01.json`, `aes-wrap-128-02.json`,
    `aes-wrap-192-01.json`, `aes-wrap-192-02.json`, `aes-wrap-256-01.json` and `aes-wrap-256-02.json`, and RFC 9052
    Appendix C.5.1, C.5.3 and C.6.1.
  - Direct with HKDF: every file of `hkdf-aes-examples` and `hkdf-hmac-sha-examples`, and RFC 9052 Appendix C.3.2.
  - HSS-LMS: every file of `hashsig`.
- The cose-wg `CWT/A_5.json` and `CWT/A_6.json`: they encrypt without the `kid` and with other nonces than RFC 8392
  Appendix A.5 and A.6, which the tests check as the RFC gives them.
- RFC 9052 Appendix B, the `RFC8152/Appendix_B.json` file: a recipient with recipients of its own, which the package
  refuses (ADR-1409 decision 5).
- RFC 8152's countersignatures, labels 7 and 9: every file of `countersign` and `countersign1`, and
  `RFC8152/Appendix_C_1_3.json` and `Appendix_C_3_3.json`, the RFC 8152 Appendix C.1.3 and C.3.3 that RFC 9052 drops,
  the second over ECDH-ES too. RFC 9338 replaced them with labels 11 and 12, and the package leaves 7 and 9 unprocessed
  ([ADR-1655](../../../docs/decisions/1655-a-cose-countersignature-is-rfc-9338s-version-2-written-into-an-encoded-message-and-verified-one-by-one-against-the-layer-it-counters.md)
  decision 1); RFC 9338 Appendix A's examples run instead, and `countersign/signed-01.json`'s countersignature, moved
  to label 11, runs as `CountersignedSignature`.
