# 1655. A COSE countersignature is RFC 9338's version 2, written into an encoded message and verified one by one against the layer it counters

- **Status:** Accepted (amended by 1670)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1409, 1636, 1637

## Context

[RFC 9338](https://www.rfc-editor.org/rfc/rfc9338), read on 2026-12-14, lets a second party sign a COSE layer without
changing it: label 11 holds one `COSE_Countersignature`, shaped as a `COSE_Signature`, or an array of them, and label
12 an abbreviated one, a bare signature whose key and algorithm the context supplies. §3.3 signs a
`Countersign_structure` over the target's protected bucket, the countersigner's, external data, the payload and every
byte string after the target's second. It deprecates RFC 8152's labels 7 and 9, whose version 1 leaves a
`COSE_Sign1` signature and a MAC tag out. Its six Appendix A examples verify under one reading of §3.3, checked on
2026-12-14. [ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
decision 10 carries every countersignature label unprocessed.

## Decision

**`ICoseSerializer` adds a version 2 countersignature to a layer of an encoded message, and reports each
countersignature of a message as verified with the caller's key or failed with a code.**

1. **Version 2 only.** Labels 11 and 12 are written and verified; 7 and 9 stay unprocessed and are never reported:
   version 1 survives a changed `COSE_Sign1` signature or MAC tag.
2. **The structure.** Context `CounterSignatureV2` with `other_fields` `[signature]` for `COSE_Sign1` and `[tag]`
   for `COSE_Mac0` and `COSE_Mac`; `CounterSignature` without it for `COSE_Sign`, `COSE_Encrypt0` and
   `COSE_Encrypt`, whose payload is the ciphertext, and for a `COSE_Signature` or a full countersignature, whose
   protected bucket is `body_protected` and whose signature is the payload. An abbreviated countersignature uses
   `CounterSignature0` or `CounterSignature0V2` and omits `sign_protected`, as §3.3 says, as python-cwt and wolfCOSE
   do. Each structure is written in the deterministic encoding.
3. **Targets.** `CoseCountersignatureTarget` names the message body of any of the six types, a `COSE_Signature` of a
   `COSE_Sign`, or a full countersignature of either at any depth. §3.3 gives no structure for a `COSE_recipient`,
   so a recipient's countersignature is never written, verified or counted.
4. **Shapes.** Label 11 is one `COSE_Countersignature` or a non-empty array of them, label 12 a byte string, both in
   an unprotected bucket only; any other is `invalid_header` on every read. The library owns both labels: a caller's
   header that sets one is an `ArgumentException`. One full countersignature is written alone, more as an array; a
   layer holds at most one abbreviated countersignature.
5. **Writing.** `CountersignAsync` and `CountersignAbbreviatedAsync` read the message under the reader's rules, sign
   the structure with a registered signature algorithm and write the message again with only the target's unprotected
   bucket changed: every protected bucket, content, signature, tag and ciphertext keeps its bytes. They verify nothing
   first, since a countersigner may hold no key of the message.
6. **Verifying.** `VerifyCountersignatures` returns one `CoseCountersignatureResult` per countersignature, nested
   ones included, each verified or failed with its own code: `critical_header_not_understood`, an algorithm code,
   `key_not_found`, a certificate code or `invalid_signature`. A full countersignature's `alg` is protected and
   permitted, and its key is chosen as ADR-1409 decision 7 and
   [ADR-1654](1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md)
   decision 4 say; an abbreviated one is verified only with the `AbbreviatedAlgorithm` the caller names. The verifier
   builds each structure from the layer the countersignature sits in, so one moved to another message or layer
   fails. A malformed message, too many countersignatures or missing detached content fails the whole call.
7. **Limits.** `CoseOptions.MaxCountersignatures`, 16 by default, bounds every countersignature at every layer and
   depth: a message past it is `limit_exceeded` before any is verified, and writing one past it is refused.
8. **Telemetry.** Two rows join the table of
   [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
   decision 1, each with its span: `ncode.cose.countersign.duration`, recorded around `CountersignAsync` and
   `CountersignAbbreviatedAsync` with the countersigner's `ncode.cose.algorithm` and the message's
   `ncode.cose.message_type`, and `ncode.cose.verify_countersignatures.duration`, recorded around
   `VerifyCountersignatures` with the message's `ncode.cose.algorithm` and `ncode.cose.message_type`. A failed
   countersignature is in the result, not the outcome. The second operation is a verb and its object joined by `_`,
   as the words of one element are in
   [ADR-1636](1636-each-package-names-its-meter-and-activity-source-after-itself-and-its-instruments-attributes-and-spans-in-opentelemetrys-dotted-style.md)
   decision 3, since `verify` alone is `Verify`'s.

## Options considered

- **(a) Verifying label 7, as §1 asks for compatibility.** Rejected: a changed signature or tag wouldn't fail it.
- **(b) An empty `sign_protected` in an abbreviated structure, as go-cose writes.** Rejected: §3.3 omits it.
- **(c) Checking countersignatures in `Verify` and `Decrypt`.** Rejected: a countersignature's verifier may hold
  no key of a MAC or an encrypted message, and those calls return content.
- **(d) Throwing on the first failed countersignature.** Rejected: the caller needs to know which failed.
- **(e) Countersigning while encoding.** Rejected: a countersignature is a second party's, made later.
- **(f) The structures, targets and reports above.** Chosen.

## Consequences

- A notary countersigns any COSE message it receives, and a verifier checks each countersignature on its own.
- RFC 9338 A.3.1 is refused as published, since its ECDH-ES recipient has a protected bucket (ADR-1409 decision 5);
  its countersignature verifies once that recipient is one the reader accepts, which the countersignature doesn't
  cover.
- Smell: verifying label 7 or 9, a countersignature verified against a layer other than its own, or a rewrite that
  changes a protected bucket, content, signature, tag or ciphertext.

## References

- [RFC 9338](https://www.rfc-editor.org/rfc/rfc9338) §2, §3 and Appendix A, read on 2026-12-14
- cose-wg/Examples `countersign/signed-01.json`; veraison/go-cose, dajiaji/python-cwt and wolfSSL/wolfCOSE
- `src/NCode.Cose/DefaultCoseSerializer.Countersign.cs` and `src/NCode.Cose/Messages/CoseCountersignatures.cs`
- [#153](https://github.com/NCodeGroup/Jose/issues/153) (this decision)
