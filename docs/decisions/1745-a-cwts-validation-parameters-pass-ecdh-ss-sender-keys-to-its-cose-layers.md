# 1745. A CWT's validation parameters pass ECDH-SS sender keys to its COSE layers

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1742

## Context

[ADR-1742](1742-cose-ecdh-ss-names-its-senders-static-key-and-a-cose-mac-takes-ecdh-recipients.md) decision 3 lets an
ECDH-SS recipient name its sender's static key by its key id, `-3`, and finds that key among the `SenderKeys` of
`CoseDecryptionParameters` or `CoseVerificationParameters`; with none, the candidate yields no key.
`DefaultCwtValidator` builds those parameters from `CwtValidationParameters`, which held no sender keys, so an
encrypted or MACed CWT whose ECDH-SS recipient names its sender failed with `decryption_failed` or
`invalid_signature` whatever keys the caller held.

## Decision

**`CwtValidationParameters.SenderKeys` holds the sender keys that a CWT's ECDH-SS recipients may name, and the
validator passes them as they are to each COSE layer it unwraps.**

1. **One set for both layers.** The validator gives `SenderKeys` to the `CoseDecryptionParameters` of the encryption
   layer and to the `CoseVerificationParameters` of the signed or MACed message, as it gives
   `ValidKeyDistributionAlgorithms` to both.
2. **Default and storage.** The default is empty, which leaves a recipient that names its sender without a sender
   key, as ADR-1742 decision 3 says. The property copies its value into an immutable array and refuses `null` with
   an `ArgumentNullException`, as the parameters' other key collections do.
3. **A carried key needs none.** A recipient that carries its sender's key whole, `-2`, uses it as carried, so
   `SenderKeys` names only the senders a receiver trusts by key id.

## Options considered

- **One `SenderKeys` property for both layers (chosen).** It mirrors the COSE parameters, and a sender key is the
  same key in either layer.
- **Separate sender keys for the encryption layer and the message.** Rejected: no case needs them apart, and the
  validator already passes one set of key distribution algorithms to both.
- **No change.** A CWT validated through NCode.Cwt could not use a recipient that names its sender.

## Consequences

- A CWT whose ECDH-SS recipient names its sender's key by key id validates through NCode.Cwt with that key in
  `SenderKeys`, and fails with `decryption_failed` or `invalid_signature` without it.
- Smell: a sender key the validator accepts and doesn't pass to a layer it unwraps.

## References

- `src/NCode.Cwt.Abstractions/Validation/CwtValidationParameters.cs`,
  `src/NCode.Cwt/Validation/DefaultCwtValidator.cs`
- [#630](https://github.com/NCodeGroup/Jose/issues/630) (this decision)
