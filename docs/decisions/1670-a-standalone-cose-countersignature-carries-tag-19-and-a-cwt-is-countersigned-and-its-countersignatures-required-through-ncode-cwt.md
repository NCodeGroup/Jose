# 1670. A standalone COSE countersignature carries tag 19, and a CWT is countersigned and its countersignatures required through NCode.Cwt

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1410, 1637, 1655

## Context

[RFC 9338](https://www.rfc-editor.org/rfc/rfc9338) §3.1, read on 2026-12-14, lets a full countersignature travel apart
from its message under CBOR tag 19, which §5.1 registers as a "COSE standalone V2 countersignature".
[ADR-1655](1655-a-cose-countersignature-is-rfc-9338s-version-2-written-into-an-encoded-message-and-verified-one-by-one-against-the-layer-it-counters.md)
writes countersignatures only into the message. A CWT's message sits under tag 61 (RFC 8392 §6), which the COSE reader
refuses, and the validator of
[ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md) checks
no countersignature.

## Decision

**`ICoseSerializer` writes, verifies and attaches a standalone countersignature, and `ICwtIssuer` and `ICwtValidator`
countersign a CWT and require a verified countersignature when the caller's policy names the countersigners.**

1. **The standalone form.** `CountersignStandaloneAsync` signs what `CountersignAsync` signs and returns
   `#6.19(COSE_Countersignature)` alone. It is read only under tag 19: untagged is `untagged_message`, another tag
   `unsupported_message_type`, another shape or a trailing byte `invalid_message`, and one carrying a countersignature
   of its own `invalid_header`. Label 11 stays untagged, and the message reader refuses tag 19.
2. **Verifying it.** `VerifyStandaloneCountersignature` takes the message and the target, which the verifier names, and
   returns one `CoseCountersignatureResult` at index 0, as ADR-1655 decision 6 says.
3. **Attaching it.** `AttachCountersignature` appends it, untagged, to its target's label 11, changing only that
   bucket, under ADR-1655 decision 7's limit, and verifies nothing.
4. **Countersigning a CWT.** `ICwtIssuer.CountersignAsync` and `CountersignStandaloneAsync` countersign the body of a
   token's `COSE_Sign1` or `COSE_Mac0`, keeping its CWT tag. An encrypted token is refused: its countersignature would
   attest the ciphertext, not the claims (RFC 9338 §3).
5. **Requiring it.** With a `CwtValidationParameters.Countersignatures` policy, a token whose authenticated message,
   decrypted first, has no countersignature of its body that verifies with the policy's keys, carried or standalone,
   fails with `invalid_countersignature`; one that fails beside one that verifies fails nothing, since anyone who
   relays a token can add one. The check runs before the claims are read; its results are in
   `CwtValidationResult.Countersignatures`.
6. **Telemetry.** The standalone methods record ADR-1655 decision 8's instruments; `AttachCountersignature` records
   nothing, as `Inspect` doesn't. `ncode.cwt.countersign.duration` and its span join the table of
   [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
   decision 1, with the countersigner's `ncode.cose.algorithm`.

## Options considered

- **(a) Reading an untagged standalone countersignature.** Rejected: nothing tells it from a `COSE_Signature`.
- **(b) Carrying the target in it.** Rejected: RFC 9338 gives it no field.
- **(c) Countersigning a CWT while issuing it.** Rejected, as ADR-1655 option (e) is.
- **(d) Refusing a CWT for any countersignature that fails.** Rejected: anyone who relays a token can add one.
- **(e) The forms, checks and policy above.** Chosen.

## Consequences

- A notary returns its countersignature alone, a holder keeps or attaches it, and a verifier checks it against the
  layer it names; a CWT validator that names countersigners accepts only a token they countersigned.
- Smell: a standalone countersignature verified against a layer the verifier didn't name, a CWT countersignature over
  ciphertext, or a policy that passes a token with no verified countersignature.

## References

- [RFC 9338](https://www.rfc-editor.org/rfc/rfc9338) §3.1 and §5.1, read on 2026-12-14; RFC 8392 §6
- `src/NCode.Cose/DefaultCoseSerializer.Countersign.cs`, `src/NCode.Cwt/Issuance/DefaultCwtIssuer.cs`,
  `src/NCode.Cwt/Validation/DefaultCwtValidator.cs`
- [#227](https://github.com/NCodeGroup/Jose/issues/227) and [#228](https://github.com/NCodeGroup/Jose/issues/228)
