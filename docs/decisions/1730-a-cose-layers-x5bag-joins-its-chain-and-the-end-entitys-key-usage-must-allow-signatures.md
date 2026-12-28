# 1730. A COSE layer's x5bag joins its chain, and the end-entity's key usage must allow signatures

- **Status:** Accepted
- **Date:** 2026-12-28
- **Deciders:** NCode Group
- **Amends:** 1654

## Context

[ADR-1654](1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md)
leaves `x5bag` unprocessed (decision 1). [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360) §2, read on 2026-12-28,
gives `x5bag` (32) the shape of `x5chain`: an unordered bag that may hold extraneous certificates, untrusted input in
either bucket. The end-entity certificate must be integrity protected, such as by a protected `x5bag` or by a protected
`x5t`. A chain build checks no key usage of the end-entity certificate
([#579](https://github.com/NCodeGroup/Jose/issues/579)).

## Decision

**With a chain policy, `x5bag` helps the chain build and, with an `x5t`, names the end-entity certificate, whose key
usage must allow digital signatures.**

1. **Shape, amends ADR-1654 decision 1.** An `x5bag` that is neither a byte string nor an array of two or more is
   `invalid_header`, as such an `x5chain` is.
2. **Beside a chain.** The certificates of an `x5bag` join those of the `x5chain` as untrusted ones the build may use.
3. **Without a chain, amends ADR-1654 decision 4.** The bag's certificate an `x5t` names is the end-entity
   certificate; the `x5t` or the bag must be protected, or else `invalid_header`, and an `x5t` that names none is
   `certificate_thumbprint_mismatch`. A bag without an `x5t` supplies no key, since it may hold others' certificates.
4. **Key usage, amends ADR-1654 decision 5.** After the validity check, an end-entity certificate whose key usage
   extension doesn't allow `DigitalSignature` is `certificate_key_mismatch`, the code of a key unfit for its layer.
   An extended key usage stays with the policy's `ApplicationPolicy`.
5. **Revocation** stays the policy's `RevocationMode`, checked once the chain builds (ADR-1654 decision 3); a revoked
   certificate is `untrusted_certificate`. No public type or code is added.
6. **An `x5t` alone, amends ADR-1654 decision 4 and its option (e).** A layer with an `x5t` but neither an `x5chain`
   nor an `x5bag` verifies only with the `Keys` whose certificate the `x5t` hashes, or else
   `certificate_thumbprint_mismatch`; those keys are the caller's own, so no chain is built for them.

## Options considered

- **(a) Leaving `x5bag` unprocessed.** Rejected: a sender that sends an intermediate in the bag can't be verified.
- **(b) Taking a bag's only end-entity certificate without an `x5t`.** Rejected: the bag may hold extraneous ones.
- **(c) A new code for key usage.** Rejected: `certificate_key_mismatch` already names an unfit key.
- **(d) The rules above.** Chosen.

## Consequences

- A message whose end-entity certificate's key usage refuses signatures fails verification.
- A message with an `x5t` alone verifies only with a caller's key whose certificate the `x5t` names, and fails when it names none.
- Smell: a key taken from `x5bag` without an `x5t` or a policy, or an end-entity key used whose key usage refuses
  signatures.

## References

- [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360) §2, read on 2026-12-28
- `src/NCode.Cose/Messages/CoseCertificateResolver.cs`
- [#579](https://github.com/NCodeGroup/Jose/issues/579) (this decision)
