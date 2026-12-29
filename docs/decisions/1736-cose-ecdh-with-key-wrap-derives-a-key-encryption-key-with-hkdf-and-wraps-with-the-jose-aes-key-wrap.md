# 1736. COSE ECDH with key wrap derives a key-encryption key with HKDF and wraps with the JOSE AES key wrap

- **Status:** Accepted (amended by 1743)
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1409, 1735

## Context

[ADR-1735](1735-cose-ecdh-es-derives-its-content-key-with-hkdf-over-the-registered-key-agreements.md) adds ECDH-ES with
HKDF as a direct key agreement and leaves ECDH with AES key wrap out of ADR-1409's scope (its decision 4).
[RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §6.4.1, read on 2026-12-29, defines ECDH-ES + A128KW, A192KW and
A256KW (`-29` to `-31`) and ECDH-SS + A128KW, A192KW and A256KW (`-32` to `-34`). Each agrees a shared secret as
§6.3.1 does, derives a key-encryption key of the key wrap's size with HKDF and SHA-256 over the `COSE_KDF_Context`,
and wraps a content key drawn on its own with the AES key wrap of §6.2.1 (RFC 3394). The context names the key wrap
(`-3`, `-4` or `-5`), not the content algorithm, and the key wrap's size. ECDH-SS agrees with the sender's static key
in place of an ephemeral one. RFC 9052 Appendices C.3.4 (`COSE_Encrypt`, ECDH-SS + A128KW) and C.5.4 (`COSE_Mac`,
ECDH-ES + A128KW) and the cose-wg `ecdh-wrap-examples` publish the intermediates.

The JOSE library registers A128KW, A192KW and A256KW as key management algorithms over a symmetric key of their size,
and ECDH-ES+A128KW and its siblings with Concat KDF (RFC 7518 §4.6), whose derived keys differ from COSE's.

## Decision

**ECDH with AES key wrap is the COSE package's own ECDH algorithm with a key wrap: HKDF derives the key-encryption
key, and the registered JOSE AES key wrap of that size wraps and unwraps the content key under it.**

1. **Data, amends ADR-1735 decision 1.** `CoseEcdhHkdf` gains an optional `CoseEcdhKeyWrap`: the COSE identifier of
   the key wrap, which the context gives as its algorithm, the JOSE name of the key wrap, and the size of the key it
   needs. `AddCoseLibrary()` registers six more `CoseEcdhHkdf` values, `ECDH-ES+HKDF-256+A128KW` to
   `ECDH-SS+HKDF-256+A256KW`, whose names differ from JOSE's Concat KDF algorithms, so the catalog never binds a COSE
   identifier to those.
2. **Binding.** The catalog builds a `CoseEcdhAlgorithm` with a key wrap over the JOSE key management algorithm its
   `CoseEcdhKeyWrap` names, and leaves it out when that algorithm is not registered, as it leaves out a descriptor no
   implementation has. With a key wrap the algorithm supports key wrapping, and its content key sizes and wrapped size
   are the key wrap's.
3. **Wrapping.** `WrapContentKey` and `TryUnwrapContentKey` hold the derived key as a symmetric key and call the JOSE
   key wrap, so a tampered wrapped key fails its integrity check with a `JoseException`. An algorithm without a key
   wrap refuses both with `InvalidOperationException`.
4. **Scope, amends ADR-1409 decision 10 and ADR-1735 decision 4.** The identifiers and the derivation land now. The
   public `CoseAlgorithms` descriptors, the recipient's encoding and decoding in `COSE_Encrypt` and `COSE_Mac`, and the
   end-to-end examples land after the ECDH recipients of [#601](https://github.com/NCodeGroup/Jose/issues/601), in the
   follow-up that wires the key wrap into them.

## Options considered

- **(a) JOSE's ECDH-ES+A128KW and its siblings.** Rejected: they derive with Concat KDF, so the keys differ.
- **(b) A copy of RFC 3394 in the COSE package.** Rejected: the JOSE package's AES key wrap is registered and tested,
  and a second copy would drift from it.
- **(c) The COSE ECDH algorithm with a key wrap it finds by name.** Chosen: one more registration per algorithm, no
  `switch`, and the catalog's existing rule for a missing implementation.
- **(d) A separate algorithm class for the key wrap variants.** Rejected: the key agreement and derivation are the
  same, and only the step after the derivation differs.

## Consequences

- [#588](https://github.com/NCodeGroup/Jose/issues/588) lands the identifiers `-29` to `-34`, `CoseEcdhKeyWrap`, the key wrap in `CoseEcdhAlgorithm`, and its binding
  and registration, checked against the published intermediates of RFC 9052 Appendices C.3.4 and C.5.4 and the
  cose-wg `ecdh-wrap-examples`.
- No release offers a descriptor for `-29` to `-34` until a recipient uses them.
- Smell: a key-encryption key derived over a context that names the content algorithm, or a COSE ECDH algorithm bound
  to a JOSE Concat KDF algorithm.

## References

- [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §5.2, §6.2.1 and §6.4.1,
  [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) Appendices C.3.4 and C.5.4,
  [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394), read on 2026-12-29
- `src/NCode.Cose/Algorithms/CoseEcdhAlgorithm.cs`, `src/NCode.Cose/Algorithms/CoseEcdhKeyWrap.cs`,
  `src/NCode.Cose/Algorithms/DefaultCoseAlgorithmCatalog.cs`, `src/NCode.Cose/DefaultRegistration.cs`
- [#588](https://github.com/NCodeGroup/Jose/issues/588) (this decision) and
  [#601](https://github.com/NCodeGroup/Jose/issues/601) (the recipients)
