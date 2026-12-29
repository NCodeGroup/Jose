# 1747. The ECDH-SS key wrap examples are written again through the existing random source, and C.5.4 is excluded

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** NCode Group

## Context

The cose-wg `ecdh-wrap-examples` publish 18 ECDH-SS files (`p256-ss-wrap-*` and `p521-ss-wrap-*`, `-01` to `-03`), and
[RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) Appendix C.5.4 publishes a multi-recipient `COSE_Mac`. The tests in
`tests/NCode.Cose.Tests/SpecificationExamples/EcdhWrapSpecificationExampleTests.cs` write the ECDH-ES files and C.3.3
again byte for byte, through `QueueRandomSource` for the content key and the IV and `CoseTestHost`'s fixed ephemeral
key. The README of that folder says the ECDH-SS files aren't written again.

The facts that hold, read from the files at commit `53c9d63` of the cose-wg repository on 2026-12-30:

- An ECDH-SS wrap file's `rng_stream` holds a content key and, for `COSE_Encrypt`, a 12-byte IV, and nothing else. Its
  recipient has no PartyU nonce and no salt, and its sender key has no key id, so the recipient carries the static key
  whole, as `-2`.
- The writer draws a 64-byte PartyU nonce (`-22`) for each ECDH-SS recipient that has neither a salt nor a nonce, key
  wrap included, and the nonce is part of the context the key-encryption key is derived over; a reader accepts a
  key-wrap recipient without either
  ([ADR-1743](1743-cose-ecdh-with-aes-key-wrap-is-a-recipient-of-cose-encrypt-and-cose-mac-beside-others.md) decision 5,
  `AddStaticSender` in `src/NCode.Cose/DefaultCoseSerializer.Ecdh.cs`). `CoseRecipient.SenderKey` already takes the
  sender's private key
  ([ADR-1742](1742-cose-ecdh-ss-names-its-senders-static-key-and-a-cose-mac-takes-ecdh-recipients.md) decision 2).
- The files write each header map and the static `COSE_Key` in the order their generator wrote them. The package writes
  the deterministic order of RFC 8949 §4.2.1, so the tests already apply a byte replacement to the published bytes
  before they compare.
- C.5.4's ECDH-ES recipient carries its ephemeral key as a compressed point, and its A256KW recipient an unprotected
  `alg`; the packages write neither.

## Decision

**The 18 ECDH-SS wrap examples are written again from the content key and IV their `rng_stream` publishes, the sender
key they carry and a nonce the test gives, with the test seams that exist, and compared in every byte but the nonce the
writer adds and the wrapped content key that nonce changes; no production or test seam is added. C.5.4 is verified and
not written again.**

1. Each ECDH-SS wrap test queues the content key, a 64-byte nonce and, for `COSE_Encrypt`, the IV in a
   `QueueRandomSource`, in the order the writer draws them, gives the recipient the file's sender key through
   `SenderKey`, and encodes. It applies to the published bytes the same kind of order normalization the ECDH-ES tests
   apply, the header-map order and the order of the static key's labels, and adds the nonce entry; the message then
   matches in every byte but the wrapped content key, which must differ, and decrypts or verifies with the recipient's
   key.
2. A file whose bytes still differ after that normalization in anything but an order, the nonce entry and the wrapped
   content key is excluded with its reason in `tests/NCode.Cose.Tests/SpecificationExamples/README.md`, never worked
   around with a production member.
3. C.5.4 stays verified through its A256KW and ECDH-ES recipients, as the README says.

## Options considered

| Option | Cost | Result |
| --- | --- | --- |
| (a) A new seam that leaves out the nonce, so the bytes match whole | A test-only hook in `src/NCode.Cose` | Rejected: adds product surface only to undo a nonce the writer draws by design |
| (b) Document all ECDH-SS examples and C.5.4 as decode and verify only | README edit only | Rejected: gives up a byte-for-byte check the inputs allow |
| (c) Existing seams, order normalization, C.5.4 excluded | One theory and a README edit, as for ECDH-ES | Chosen |
| (d) Do nothing | None | Rejected: the issue stays open and the README's claim stays unchecked |

## Consequences

- The ECDH-SS wrap files gain an encoder check beside the ECDH-ES one: a change to the static-key encoding, the nonce
  entry or the order the writer draws its random values in fails a test, and the message the writer wrote must decrypt
  or verify.
- The files can't be matched byte for byte, since the nonce changes the wrapped content key. Planning [#635](https://github.com/NCodeGroup/Jose/issues/635) confirmed
  that the 18 files differ from the package output only in order, the nonce entry and the wrapped content key, so none
  is excluded under decision 2.
- C.5.4 stays excluded until the packages write a compressed ephemeral point, which no decision asks for.

## References

- [ADR-1742](1742-cose-ecdh-ss-names-its-senders-static-key-and-a-cose-mac-takes-ecdh-recipients.md): COSE ECDH-SS
  names its sender's static key, and a COSE_Mac takes ECDH recipients
- [ADR-1743](1743-cose-ecdh-with-aes-key-wrap-is-a-recipient-of-cose-encrypt-and-cose-mac-beside-others.md): COSE
  ECDH with AES key wrap is a recipient of COSE_Encrypt and COSE_Mac beside others
- [#635](https://github.com/NCodeGroup/Jose/issues/635)
- `tests/NCode.Cose.Tests/SpecificationExamples/EcdhWrapSpecificationExampleTests.cs`
