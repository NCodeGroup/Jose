# 1742. COSE ECDH-SS names its sender's static key, and a COSE_Mac takes ECDH recipients

- **Status:** Accepted (amended by 1743, 1745)
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1735

## Context

[ADR-1735](1735-cose-ecdh-es-derives-its-content-key-with-hkdf-over-the-registered-key-agreements.md) lands ECDH-ES
with HKDF (`-25`, `-26`) as a direct recipient of `COSE_Encrypt`, and its decision 4 keeps ECDH-SS (`-27`, `-28`) and
ECDH recipients of a `COSE_Mac` out. [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §6.3.1, read on 2026-12-29,
defines ECDH-SS as ECDH-ES with the sender's static key in place of an ephemeral one: the recipient carries the
static key (`-2`) or its key id (`-3`), and a PartyU nonce (`-22`) or a salt (`-20`), since two static keys always
agree the same secret. A direct recipient of a `COSE_Mac` derives the MAC key over a context that names the MAC
algorithm. RFC 9052 Appendix C.5.2 and the cose-wg `ecdh-direct-examples` and `X25519-tests` publish such messages.

## Decision

**ECDH-SS is the COSE ECDH algorithm with a static sender key the caller gives, and a `COSE_Mac` takes a direct
ECDH-ES or ECDH-SS recipient.**

1. **Algorithms.** `CoseAlgorithms.EcdhSsHkdf256` and `EcdhSsHkdf512` describe `-27` and `-28`; `AddCoseLibrary()`
   registers them over the same `CoseEcdhAlgorithm`, marked static.
2. **Sender key, amends ADR-1735 decision 4.** `CoseRecipient.SenderKey` holds the sender's private key. The
   encoder requires it, requires that the key agreement that accepts the recipient key accepts it, writes `-3` with
   its key id when it has one and `-2` with its public `COSE_Key` otherwise, and draws a 64-byte `-22` nonce unless
   the caller gives a salt or a nonce. A caller's own `-2` or `-3`, or a sender key on any other recipient, is
   refused with `ArgumentException`.
3. **Reading.** A recipient needs exactly one of `-2` and `-3`, and a salt or a nonce, or fails with
   `invalid_header`. A `-3` names the first of `SenderKeys`, on `CoseDecryptionParameters` and
   `CoseVerificationParameters`, whose key id matches and whose type the algorithm takes; with none, the candidate
   yields no key. A `-2` key is used as carried.
4. **`COSE_Mac`, amends ADR-1735 decision 4.** A direct ECDH recipient of a `COSE_Mac` derives a key of the size of
   the MAC's hash, bound to the MAC algorithm, and that key is the MAC key. It is the message's only recipient.

## Options considered

- **(a) A separate algorithm class for ECDH-SS.** Rejected: only the peer key differs.
- **(b) The sender key in `CoseCredentials`.** Rejected: credentials name the recipient's key.
- **(c) Always carry the static key.** Rejected: C.5.2 names it by key id, and a receiver checks the key it trusts.
- **(d) `SenderKey` on the recipient and `SenderKeys` on the parameters.** Chosen.

## Consequences

- A message with a `-2` static key proves only that its sender holds that key: the result doesn't name the sender,
  so a receiver that must know who sent it names its senders by key id through `SenderKeys`.
- ECDH with AES key wrap (`-29` to `-34`) stays out, as ADR-1736 says.

## References

- [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §5.2 and §6.3.1, [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)
  Appendix C.5.2, read on 2026-12-29
- `src/NCode.Cose/DefaultCoseSerializer.Ecdh.cs`, `src/NCode.Cose/DefaultCoseSerializer.Mac.cs`
- [#619](https://github.com/NCodeGroup/Jose/issues/619), [#620](https://github.com/NCodeGroup/Jose/issues/620) and
  [#621](https://github.com/NCodeGroup/Jose/issues/621)
