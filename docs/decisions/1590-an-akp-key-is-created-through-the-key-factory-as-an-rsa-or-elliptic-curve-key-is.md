# 1590. An AKP key is created through the key factory as an RSA or elliptic-curve key is

- **Status:** Moved to [NCodeGroup/Secrets ADR-1590](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md)
- **Date:** 2026-12-10
- **Deciders:** NCode Group
- **Amends:** 1118

## Context

[ADR-1118](1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md) decision 2
reaches an `AkpSecretKey`, the key post-quantum ML-DSA (FIPS 204, RFC 9964) signs with, only through
`AkpSecretKeyTypeDescriptor`, the key-type seam of
[ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md).
That seam generates and stores key material: `GenerateKeyMaterial` writes PKCS#8 to a buffer writer the caller
supplies, its `KeySizeBits` must equal the parameter set's public-key size in bits, and `DeserializeKeyMaterial` turns
the written bytes into a key. A caller who only wants to sign with ML-DSA has to know all three.

`ISecretKeyFactory` is the typed primitive for the built-in families. It makes an RSA key from an `RSA`, an
elliptic-curve key from an `ECAlgorithm`, a verify-only key from either one's public half, and each from PEM, PKCS#8
or SPKI, and it has no member for AKP. The BCL `MLDsa` type does what `RSA` and `ECDsa` do for those families:
`MLDsa.GenerateKey` makes a key for a parameter set, and `MLDsa` imports PEM, PKCS#8 and SPKI. Its PKCS#8, SPKI and
PEM members are `[Experimental]` (`SYSLIB5006`), as ADR-1118 decision 4 records.

## Decision

**`ISecretKeyFactory` creates an AKP key as it creates an RSA or elliptic-curve key: from an `MLDsa`, from its public
half, and from PEM, PKCS#8 or SPKI.**

1. **The members.** `CreateAkp(metadata, MLDsa key, certificate = null)` makes a key that signs, with the private key
   exported as PKCS#8 and kept encrypted in memory through `ISecretKeyMaterialProtector`, as every factory method
   keeps it. `CreateAkpPublicKey(metadata, MLDsa publicKey, certificate = null)` makes a verify-only key from the raw
   public key alone. `CreateAkpPem` and `CreateAkpPkcs8` import a private key, and `CreateAkpSpki` a public key, each
   with an optional certificate, as `CreateRsaPem`, `CreateRsaPkcs8` and `CreateRsaSpki` do.
2. **The parameter set is the key's.** The key's `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` comes from the `MLDsa` key, so
   the factory takes no parameter set or size of its own.
3. **No generation member.** A caller generates the key with `MLDsa.GenerateKey(MLDsaAlgorithm)` and passes it to
   `CreateAkp`, as it creates an `RSA` or `ECDsa` and passes it to `CreateRsa` or `CreateEcc`. Generation for stored
   keys stays the descriptor's `GenerateKeyMaterial`.
4. **A public-only key refused.** `CreateAkp` with an `MLDsa` that holds no private key throws the
   `CryptographicException` its PKCS#8 export throws, as `CreateRsa` does for an `RSA` without one.
5. **Suppressed at the call sites.** The factory's calls to the `[Experimental]` container-format members suppress
   `SYSLIB5006` around them, with a comment that points to ADR-1118 and this record. The members themselves take no
   `[Experimental]` attribute: RFC 9881 fixes the encodings.
6. **Not decided here.** An ML-DSA certificate in `Create(metadata, X509Certificate2)` and its collection form, and a
   remote AKP key, are left out: `AkpSecretKey` carries no issuer certificates, so the collection form would drop a
   key's chain.

This amends ADR-1118 decision 2, whose descriptor stays the seam for stored and generated key material.

## Options considered

- **A generation member on the factory, such as `GenerateAkp(metadata, MLDsaAlgorithm)`.** Rejected: no other family's
  factory generates, and `MLDsa.GenerateKey` already does it in one call.
- **Members named for the algorithm, `CreateMlDsa…`.** Rejected: the factory names each method for its key type, as
  `CreateRsa` and `CreateEcc` do, and RFC 9964's key type is `AKP`.
- **The descriptor alone, documented.** Rejected: it asks a caller who wants to sign for a buffer writer and a key size
  in bits, and the product advertises ML-DSA as built in.
- **The factory members of every other family, for AKP (chosen).**

## Consequences

- Signing with ML-DSA takes `MLDsa.GenerateKey` and `CreateAkp`, and a verifier takes `CreateAkpPublicKey` or
  `CreateAkpSpki`, the shape a caller already knows from RSA and ECDSA.
- `ISecretKeyFactory` gains five members; an implementation of its own outside the product implements them too.
- The tests round-trip every parameter set and no-op where `MLDsa.IsSupported` is false.
- Smell: an AKP key built by hand from `DefaultAkpSecretKey` or the descriptor where the factory would do.

## References

- [ADR-1118](1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md), the ML-DSA
  algorithms and the AKP key type
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md),
  the key-type seam
- [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) and [RFC 9881](https://www.rfc-editor.org/info/rfc9881)
- Code: `ISecretKeyFactory` in `NCode.Jose.Secrets.Abstractions`, `DefaultSecretKeyFactory` in `NCode.Jose.Secrets`
- [#79](https://github.com/NCodeGroup/Jose/issues/79) (this decision)
