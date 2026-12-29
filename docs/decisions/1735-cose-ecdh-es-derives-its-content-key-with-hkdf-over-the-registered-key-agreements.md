# 1735. COSE ECDH-ES derives its content key with HKDF over the registered key agreements

- **Status:** Accepted (amended by 1736, 1742, 1743)
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1409

## Context

[ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
leaves ECDH-ES and ECDH-SS out (decision 10) and keeps a recipient's protected bucket empty (decision 5). ECDH is the
key agreement of COSE that most deployments use, such as ISO mdoc session encryption and EUDI wallets.
[RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §6.3, read on 2026-12-29, defines ECDH-ES + HKDF-256 (`-25`) and
ECDH-ES + HKDF-512 (`-26`) as direct key agreements: an ephemeral key, sent in the recipient's `ephemeral key` header
parameter (`-1`), agrees a shared secret with the recipient's static key, and HKDF (RFC 5869) derives the content key
from it, with an optional `salt` (`-20`) and the `COSE_KDF_Context` of §5.2 as its info. The context binds the content
algorithm, the key size, the recipient's protected bucket and the PartyU and PartyV values (`-21` to `-26`). RFC 9052
Appendix C.3.1 puts the recipient's `alg` in its protected bucket, which the context covers, and sends a compressed
`y` coordinate (§7.1.1 of RFC 9053).

The JOSE library implements ECDH-ES with Concat KDF (RFC 7518 §4.6), through an `IEcdhKeyAgreement` per key family:
`EccEcdhKeyAgreement` for P-256, P-384 and P-521, and `OkpEcdhKeyAgreement` in `NCode.Jose.EdDsa` for X25519 and X448.
A key agreement draws the ephemeral key and returns its public half and the shared secret, or agrees with a public key
it is given. JOSE has no HKDF algorithm, so no JOSE algorithm can bind `-25` or `-26`.

## Decision

**ECDH-ES with HKDF is a COSE algorithm over the registered key agreements, for direct recipients of `COSE_Encrypt`;
its recipient carries `alg` in a protected bucket, which only an ECDH recipient may have.**

1. **Binding, amends ADR-1409 decision 4.** The descriptors of ECDH-ES + HKDF-256 (`-25`) and ECDH-ES + HKDF-512 (`-26`)
   are of class key distribution, with the JOSE algorithm names `ECDH-ES+HKDF-256` and `ECDH-ES+HKDF-512`. No JOSE
   algorithm has those names, so `AddCoseLibrary()` registers an internal `CoseEcdhHkdf` for each, a name and the hash
   of HKDF, as data beside the descriptors, and the catalog binds a key distribution descriptor that no JOSE algorithm
   implements to the `CoseEcdhAlgorithm` of its name, a key management algorithm with HKDF over every registered
   `IEcdhKeyAgreement`, so no `switch` names an algorithm. Its key types are the key agreements': EC on P-256, P-384 or
   P-521, and OKP on X25519 or X448 once `AddEdDsa()` registers its key agreement. Without a key agreement the
   descriptor is left out. It runs only through a COSE recipient: its JOSE members throw.
2. **Encoding.** An ECDH recipient is a direct recipient, so it is the only one. The serializer draws the ephemeral key
   through the recipient key's key agreement, writes its public half as a `COSE_Key` in the unprotected bucket, writes
   `alg` in the protected bucket and derives the content key with HKDF over the `COSE_KDF_Context`. The caller's
   unprotected headers give `salt` and the PartyU and PartyV values; a value of the wrong type is an
   `ArgumentException`, and so is a caller's `ephemeral key`.
3. **Decoding.** A reader takes the recipient's `alg` from either bucket and refuses with `invalid_header` a recipient
   that has a protected bucket unless its `alg` is a registered ECDH algorithm, so other recipients keep ADR-1409
   decision 5's rule and RFC 9052 Appendix C.5.4 still fails. A missing or malformed `ephemeral key`, `salt` or PartyU or
   PartyV value is `invalid_header`. A compressed `y` on P-256, P-384 or P-521 is decompressed before the key converter
   reads the key; a point off the curve is `invalid_header`. A key that yields no content key, a public or remote key
   among them, is tried no further, and the message fails with `decryption_failed` when no key decrypts it.
   `DecryptAsync` agrees locally too. Amends ADR-1409 decisions 5 and 8.
4. **Scope, amends ADR-1409 decision 10.** ECDH-SS (`-27` and `-28`), ECDH with AES key wrap (`-29` to `-34`), an ECDH
   recipient of a `COSE_Mac` and an ECDH recipient key in a key management service stay out. An encoder refuses an ECDH
   recipient of a `COSE_Mac` with `ArgumentException`, and `Verify` skips one as unsupported.

## Options considered

- **(a) A JOSE algorithm for ECDH-ES with HKDF.** Rejected: JOSE registers no such algorithm, and the JOSE stack would
  carry an algorithm only COSE uses.
- **(b) The JOSE `ECDH-ES` algorithm with Concat KDF.** Rejected: COSE derives with HKDF over its own context, so the
  content keys differ.
- **(c) A COSE algorithm over the registered key agreements.** Chosen: the key agreements already draw ephemeral keys
  for every curve, and the catalog binds the descriptor without a JOSE name.
- **(e) A `switch` in the catalog over the descriptor's name.** Rejected: the issue asks for open vocabularies, and a
  registered `CoseEcdhHkdf` lets a later algorithm join without changing the catalog.
- **(d) A protected bucket for every recipient.** Rejected: only an algorithm whose derivation covers the bucket
  authenticates it, and ADR-1409 decision 5 refuses an unauthenticated one.

## Consequences

- #587 lands the derivation: the identifiers, the header labels, `CoseEcdhHkdf`, `CoseEcdhAlgorithm` and its binding,
  the `COSE_KDF_Context` and the point decompression, checked against the cose-wg intermediates. The public
  `CoseAlgorithms` descriptors, their registration in `AddCoseLibrary()` and decisions 2 to 4 land with the recipients,
  in [#601](https://github.com/NCodeGroup/Jose/issues/601), so no release offers a descriptor that no recipient uses.
- A `COSE_Encrypt` reaches an EC or OKP key through ECDH-ES, and RFC 9052 Appendix C.3.1, RFC 9338 Appendix A.3.1 and
  the cose-wg ECDH-ES examples decrypt as published.
- Every ECDH-ES message draws a new ephemeral key, so its bytes never repeat and a test only decrypts the examples.
- Smell: a recipient's protected bucket accepted for an algorithm other than ECDH, or an ECDH recipient whose content
  key derives without the context.

## References

- [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) §5, §6.3 and §7.1.1, [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)
  §3 and Appendix C.3.1, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), read on 2026-12-29
- `src/NCode.Cose/Algorithms/CoseEcdhAlgorithm.cs`, `src/NCode.Cose/Algorithms/CoseEcdhHkdf.cs`,
  `src/NCode.Cose/Messages/CoseKdfContext.cs`, `src/NCode.Cose/Messages/CoseEcPoint.cs`
- [#587](https://github.com/NCodeGroup/Jose/issues/587) (this decision) and
  [#601](https://github.com/NCodeGroup/Jose/issues/601) (the recipients)
