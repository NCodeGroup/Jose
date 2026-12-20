# 1561. A key is generated on one named curve, and only a symmetric key is checked by its type and size

- **Status:** Moved to [NCodeGroup/Secrets ADR-1561](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1561-a-key-is-generated-on-one-named-curve-and-only-a-symmetric-key-is-checked-by-its-type-and-size.md)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

A key to generate is described by a key type, a size and, optionally, a curve: the JSON Web Key `crv` name that the
`ecc`, `okp` and `akp` key types take, an `akp` key naming its ML-DSA parameter set in the same place. A caller with an
algorithm resolves the description against the algorithm, then checks it with the key type's
`ISecretKeyTypeDescriptor.ValidateGeneration`; a caller of `GenerateKeyMaterial` without an algorithm reaches the key
type alone
([ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)).

A curve fixes the size of its keys: P-256 keys are 256 bits, Ed448 keys 456 bits, ML-DSA-65 keys 15616 bits. The key
type's descriptor holds that fact for its own curves, including those an application or a package registers, and an
algorithm's `AlgorithmCurve` list restates it, so that a size can select one of the algorithm's curves.

Two curves of one algorithm, or of one key type's catalog, can share a size. A package that adds an `ECDH-ES` agreement
over brainpoolP256r1 gives `ECDH-ES` a second 256-bit `EC` curve beside P-256, and `AddSecp256k1()` registers
secp256k1 beside P-256 in the elliptic-curve catalog
([ADR-1068](1068-elliptic-curves-are-one-extensible-catalog-and-an-imported-point-is-checked-against-its-curve.md)), so
the `ecc` key type holds two 256-bit curves. The two are different keys, and the size, which states a key's strength,
does not say which of them is meant. The `okp` curves differ by use as well as by size: Ed25519 signs and X25519 agrees
keys, both at 256 bits, and the descriptor has no algorithm to tell a signing request from an agreement request. The
ML-DSA parameter sets, ML-DSA-44, ML-DSA-65 and ML-DSA-87, have distinct sizes.

A held key whose material is not at hand, such as a stored one, is checked by its type and size. A symmetric key is a
byte string, whose type and size are all of its parameters. An asymmetric key has parameters that its type and size do
not show, such as its curve, its parameter set or the parameters of a key type a package contributes, which an
algorithm's `IsKeyCompatible` checks on the key itself
([ADR-1389](1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md)).

This record holds the key-model decisions of
[NCodeGroup/identity ADR-1398](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1398-a-key-is-generated-on-one-named-curve-and-only-symmetric-keys-are-checked-by-size.md)
(decisions 1 to 4, and the `ValidateKeySize` rule of its decision 8), read at `v0.7.4` on 2026-12-05.

## Decision

**A key to generate resolves onto one curve: a size selects a curve only when exactly one curve has it, and every key
type on curves refuses a curve requested with another size. Only a symmetric key is checked by its type and size.**

1. **A key to generate is a declaration that resolves onto one curve.** A `KeyGenerationDeclaration` holds a CLR type,
   an optional size, an optional curve, an optional use and the algorithm. `TryResolveKeyGeneration`, an extension of
   `IAlgorithmCollection`, resolves it into a `ResolvedKeyGeneration` (the algorithm, its use, the `AlgorithmKeyType`,
   the size and the curve): a declared curve must be one of the algorithm key type's curves, a declared size passes
   through unchanged, the curve's size is taken only when no size is declared, and a key type without curves refuses a
   declared curve.
2. **A size selects a curve only when exactly one curve has it.** A declaration with a size and no curve resolves onto
   the one curve of that size that the algorithm's key type lists (`AlgorithmKeyType.GetCurves`); a size that several
   curves share is refused with an error that names them. A declaration with neither size nor curve takes the
   algorithm's first curve, its stated preference. For a key type without curves, an unset size is the smallest size
   the algorithm accepts.
3. **A key type refuses a curve requested with another size.** The `ecc`, `okp` and `akp` descriptors refuse, in
   `ValidateGeneration` and in `GenerateKeyMaterial`, a curve or parameter set whose size is not
   `SecretKeyGenerationParameters.KeySizeBits`, so the rule holds on every path, callers without an algorithm
   included. An `okp` key is generated only on a named curve, because Ed25519 and X25519 share a size and the
   descriptor has no algorithm to tell their uses apart.
4. **The `ecc` key type applies the same rule to its catalog.** An `ecc` key requested without a curve is generated on
   the catalog curve of that size (`IEccCurveCatalog.GetByCurveSizeBits`) only when exactly one catalog curve has it,
   and is otherwise refused with the curves named, so a host with `AddSecp256k1()` names the curve of every 256-bit
   `ecc` key it requests without an algorithm. The `ecc` descriptor's `ExportPublicKey` reads the `crv` from the
   catalog by the key's curve OID (`IEccCurveCatalog.TryGetByCurve`), so a key on a curve the catalog does not hold has
   no exported public key.
5. **Only a symmetric key is checked by its type and size.** `ValidateKeySize`, an extension of
   `IAlgorithmCollection`, checks a `KeySizeDeclaration` (CLR type, size, use and algorithm) only for a symmetric key,
   and refuses an algorithm key type bound to curves and a type that derives from `AsymmetricSecretKey`, as
   `ISecretKeyTypeDescriptor.IsAsymmetric` reports. An asymmetric key is checked by the key itself, through
   `ValidateKeyAlgorithm` and the algorithm's `IsKeyCompatible` (ADR-1389 decision 10). A contributed key type whose
   keys have parameters beyond their type and size derives from `AsymmetricSecretKey`; one whose keys do not is a byte
   string that its type and size describe.

The outcomes: `ES256K` resolves onto a secp256k1 key, `Ed25519` onto an Ed25519 key, `ECDH-ES` with `okp` onto X25519
at 256 bits and X448 at 448, and the polymorphic `EdDSA` onto Ed25519 at 256 bits and Ed448 at 456.

## Options considered

- **Check the size against a named curve in the resolver as well as in the key type.** Rejected: the descriptor is
  where a curve's size is known, for every curve its catalog holds, and it is the one check that a caller of
  `GenerateKeyMaterial` without an algorithm also meets. A second check in the resolver restates the descriptor's data.
- **Let a size take the first of the algorithm's curves, or the catalog's built-in curve, that has it.** Rejected: the
  size states the key's strength, not its curve, so the first curve of the size is a guess the caller did not make, and
  a brainpoolP256r1 key and a P-256 key are not interchangeable to the parties that receive them. A caller without an
  algorithm reaches the key type alone, so the key type refuses the shared size itself, or it would generate exactly
  the key the resolver refuses.
- **Let the `okp` key type select a curve by a size only one of its curves has.** Rejected: an `okp` curve is chosen by
  its use as much as by its size, which the descriptor cannot know without an algorithm, and acceptance would depend
  on which curves happen to share a size.
- **Check every held key whose material is not at hand by its type and size.** Rejected: the type and size of an
  asymmetric key do not show its curve or parameter set, so the check would accept a key that the algorithm refuses
  when it is first used.
- **State, as a separate flag, whether type and size describe a key whole.** Rejected: the key's runtime type states
  it by deriving from `AsymmetricSecretKey`, and a second fact could contradict the first.
- **One named curve per generated key, and a size check for symmetric keys alone (chosen).**

## Consequences

- A request for P-256 at 384 bits, Ed25519 at 456 bits or ML-DSA-65 at the size of ML-DSA-44 is refused by the
  resolver and by the key types alike.
- A host with `AddSecp256k1()` names the curve of every 256-bit `ecc` key it requests without an algorithm; a
  declaration that sets neither size nor curve keeps the algorithm's first curve.
- A contributed descriptor checks its own curves' sizes in `ValidateGeneration`, or a size requested with one of its
  curves is not checked.
- An asymmetric key is never declared for an algorithm on its type and size alone.
- Smell: code that picks a curve by size when several curves have it, or that checks an asymmetric key by its type and
  size.

## References

- [NCodeGroup/identity ADR-1398](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1398-a-key-is-generated-on-one-named-curve-and-only-symmetric-keys-are-checked-by-size.md)
  — decisions 1 to 4 and the `ValidateKeySize` rule of decision 8, split from it
- [ADR-1068](1068-elliptic-curves-are-one-extensible-catalog-and-an-imported-point-is-checked-against-its-curve.md) —
  the elliptic-curve catalog
- [ADR-1389](1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md):
  One algorithm name serves every key type and curve it declares, and ECDH-ES agreements are registered
  — the key types and curves an algorithm declares
- [ADR-1392](1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md) —
  algorithms bound to their curve
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the key-type descriptor
- `AlgorithmKeyType.GetCurves`, and `TryResolveKeyGeneration` and `ValidateKeySize` in
  `src/NCode.Jose.Abstractions/Algorithms/AlgorithmCollectionExtensions.cs`; `IEccCurveCatalog` in
  `NCode.Jose.Secrets.Abstractions`; `EccSecretKeyTypeDescriptor` and `AkpSecretKeyTypeDescriptor` in
  `NCode.Jose.Secrets`; `OkpSecretKeyTypeDescriptor` in `NCode.Jose.EdDsa`
- [#16](https://github.com/NCodeGroup/Jose/issues/16) (this decision)
