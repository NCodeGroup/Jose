# 1720. An algorithm checks its key through the algorithm contract, and the packages hold no copy of a key-model helper

- **Status:** Accepted
- **Date:** 2026-12-25
- **Deciders:** NCode Group
- **Amends:** 1610

## Context

NCode.Jose's source projects reference `NCode.Secrets.Abstractions` alone, so ADR-1610 decision 1 had them copy the
key-model helpers they call from the `NCode.Secrets` implementation. ADR-1715 removed the
`SecretKeyTypeDescriptorExtensions` copies. Three helpers were still copied: `SecretKeyExtensions.Validate<T>`, in
`NCode.Jose` and `NCode.Jose.EdDsa`; `KeySizesUtility`, in `NCode.Jose.Abstractions`, `NCode.Jose` and
`NCode.Jose.EdDsa`; and `SecretKeyMaterialProtectorExtensions`, in `NCode.Jose.EdDsa`.

`AlgorithmKeyType.IsKeyCompatible` is the one rule that algorithms and key agreements check a key's type, size and
curve by, yet the algorithms called the copied `Validate<T>`, which checks only the type and size, and some then
checked the curve again by name. NCode.Secrets 1.14.0
([NCodeGroup/Secrets ADR-1719](https://github.com/NCodeGroup/Secrets/blob/v1.14.0/docs/decisions/1719-the-key-material-protectors-helpers-live-with-the-protector-and-the-algorithm-size-checks-are-obsolete.md))
moves `SecretKeyMaterialProtectorExtensions` to `NCode.Secrets.Abstractions` and marks `SecretKeyExtensions.Validate<T>`
and `KeySizesUtility` in `NCode.Secrets` `[Obsolete]`: an algorithm's size check isn't a key-model concept.

## Decision

**Each helper is used from the package that owns its concept, and no package holds a copy of a key-model helper.**

1. **An algorithm's key check is the algorithm contract's.** `KeyedAlgorithm.GetCompatibleKey<TKey>(secretKey)`, in
   `NCode.Jose.Abstractions`, returns the key as `TKey`, or throws `ArgumentException` with `ParamName` `secretKey`
   when the key isn't a `TKey` or `IsKeyCompatible` fails, with a message that names the type, the size or the curve.
   Every algorithm checks its key through it. A curve check that only repeats an `AlgorithmCurve` by name is gone; a
   check that reads the key's material, such as the ECDSA curve check of ADR-1392 decision 4, stays. The member has
   its own name because a public `Validate<T>` in `NCode.Jose.Abstractions` would share its name and namespace with
   the one in `NCode.Secrets` and make the call ambiguous in an assembly that references both.
2. **A key agreement checks its key through its `AlgorithmKeyType`.** A key agreement isn't a `KeyedAlgorithm`, so it
   calls `AlgorithmKeyType.IsKeyCompatible`, then its own check of the curve itself.
3. **A content encryption key's size is checked against the sizes the algorithm declares.**
   `KeyManagementAlgorithm.IsLegalCekByteSize(kekSizeBits, cekSizeBytes)` checks a size against
   `GetLegalCekByteSizes`, and an authenticated encryption algorithm compares the key's length with its one
   `ContentKeySizeBytes`.
4. **Protecting key material is the key model's.** `NCode.Jose.EdDsa` calls `SecretKeyMaterialProtectorExtensions`
   in `NCode.Secrets.Abstractions`.
5. **One internal `KeySizesUtility`.** `NCode.Jose.Abstractions` keeps its `KeySizesUtility` as an internal detail of
   `AlgorithmKeyType.IsLegalSize` and `KeyManagementAlgorithm.IsLegalCekByteSize`; `NCode.Jose` and
   `NCode.Jose.EdDsa` hold none.

This record amends ADR-1610 decision 1, which no longer lists a copy: the packages still reference
`NCode.Secrets.Abstractions` alone.

## Options considered

- **Members of the algorithm contract (chosen).** The check every algorithm makes is the rule the contract already
  states, in one place, and a third-party algorithm calls the same member.
- **A public `Validate<T>` in `NCode.Jose.Abstractions`.** Rejected: it makes the call ambiguous wherever
  `NCode.Secrets` is also referenced.
- **Keep the internal copies.** Rejected: `Validate<T>` checks less, and NCode.Secrets marks it obsolete.

## Consequences

- A key of the right type and size on a curve the algorithm doesn't accept is refused with an `ArgumentException`
  that names the curve, where an EdDSA algorithm threw `InvalidOperationException`.
- A change to the key check is made once, in `NCode.Jose.Abstractions`.
- NCode.Jose takes the NCode.Secrets release that holds the protector's helpers in `NCode.Secrets.Abstractions`.

## References

- [ADR-1610](1610-the-packages-copy-the-key-models-helpers-they-call-and-only-a-key-type-an-algorithm-accepts-needs-a-projection.md)
  decision 1, which this record amends.
- [ADR-1392](1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md)
  decision 4.
- [#500](https://github.com/NCodeGroup/Jose/issues/500).
