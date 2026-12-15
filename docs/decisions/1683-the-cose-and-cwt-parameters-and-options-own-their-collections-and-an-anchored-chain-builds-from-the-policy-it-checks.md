# 1683. The COSE and CWT parameters and options own their collections, and an anchored chain builds from the policy it checks

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1668, 1680

## Context

[ADR-1680](1680-a-cwt-is-encrypted-after-issuance-through-icwtissuer-encrypt-and-the-cwt-parameters-own-their-collections.md)
decision 6 has `CwtValidationParameters` and `CwtCountersignaturePolicy` copy each collection when it is set, so the
CWT validator applies what it checked. The other types a caller hands the COSE serializer and the CWT issuer face the
same gap: `DefaultCoseSerializer` checks the algorithms and keys of `CoseVerificationParameters`,
`CoseDecryptionParameters` and `CoseCountersignatureParameters` and reads them again as it verifies, and it checks the
header buckets of `CoseEncodingOptions`, `CoseSigner` and `CoseRecipient` before it copies them to write.
`DefaultCwtIssuer` checks that the further claims of `CwtIssuanceParameters` hold none of the keys one through eight,
and none of the `status` claim when a status list reference is set, before it writes them. A caller that changes such
a collection between the check and the read, such as from another thread, has the library apply what it never checked,
in the CWT issuer ([#291](https://github.com/NCodeGroup/Jose/issues/291)) and in the COSE serializer
([#292](https://github.com/NCodeGroup/Jose/issues/292)).

`X509AnchoredChain.TryBuild`
([ADR-1668](1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md)
decision 3) serves the COSE serializer, the CWT validator, the JWT `x5c` resolver and a caller's own resolver. A policy
it checks and then copies for each build builds unchecked when the caller changes it between the two, such as to allow
an unknown certificate authority ([#293](https://github.com/NCodeGroup/Jose/issues/293)), and `X509ChainPolicy` is a
mutable object that any holder can change.

## Decision

**Every parameters and options type of the COSE and CWT packages owns its collections, and `TryBuild` builds only from
the copy of the policy it checks.**

1. **The rule of ADR-1680 decision 6 for every input type.** Each collection of `CoseVerificationParameters`,
   `CoseDecryptionParameters`, `CoseCountersignatureParameters`, `CoseEncodingOptions`, `CoseSigner`, `CoseRecipient`,
   `CwtIssuanceParameters`, `CwtValidationParameters` and `CwtCountersignaturePolicy` is copied when it is set, and
   one that isn't nullable refuses `null`. Each property keeps its read-only interface type, which is also the type a
   caller sets it with.
2. **The copy.** A list or collection is copied into an `ImmutableArray<T>`, and a dictionary into an
   `ImmutableDictionary<TKey, TValue>`. A value that already is one is kept as it is, so parameters the library builds
   from other parameters copy nothing again. The CBOR writer orders a map's entries itself, so the copy of a
   dictionary needn't keep the caller's order.
3. **In each accessor.** Each property copies in its own `init` accessor: the copy is one call, and a helper that
   `NCode.Cose.Abstractions` and `NCode.Cwt.Abstractions` share would be public API for that one call.
4. **No second check.** The serializer and the issuer don't check these collections for `null` again, since none can
   be.
5. **Amends ADR-1668 decision 3.** `TryBuild` copies the caller's policy once, applies the rule to that copy, and
   builds every chain from copies of it, so a change the caller makes to its policy during the call changes nothing the
   build trusts. A serializer or validator that applies the rule before it reads a message still does, so an unsafe
   policy is refused before any work.
6. **Outside the rule.** `CwtTokenStatusCheck.AcceptedStatuses` copies its statuses into a frozen set when they are
   set, since the check looks a status up in it. The byte strings, such as `ExternalAad`, and the values a collection
   holds, such as each `CoseValue`, are kept as the caller gave them. The results the library returns, such as
   `CoseVerifiedMessage` and `CwtClaimsSet`, hold collections the library built.

## Options considered

- **(a) Copying in the serializer and the issuer on each call.** Rejected: as ADR-1680 option (d), it allocates on
  every call and leaves every other reader of the parameters exposed.
- **(b) A shared public helper that copies.** Rejected: public API for one call.
- **(c) Copying a dictionary into a `FrozenDictionary<TKey, TValue>`.** Rejected: as ADR-1680 option (f), header
  buckets and claims are short and read once a call, so a frozen dictionary costs more to build and gains nothing.
- **(d) Copying the chain policy when the parameters are set.** Rejected: the parameters hand the copy out through
  their getter, where it can change all the same, and `TryBuild` takes a policy from callers that hold no parameters.
- **(e) The copies above, and `TryBuild` checking the copy it builds from.** Chosen.

## Consequences

- What the COSE serializer, the CWT issuer and the CWT validator check is what they apply, for any caller of
  `ICoseSerializer`, `ICwtIssuer` or `ICwtValidator`, and parameters reused across calls are copied once.
- Smell: a parameters or options type of the COSE or CWT packages whose collection property keeps the caller's
  collection, or code that checks one `X509ChainPolicy` and builds a chain from another.

## References

- `src/NCode.Cose.Abstractions/CoseVerificationParameters.cs` and the parameters and options types beside it
- `src/NCode.Cwt.Abstractions/Issuance/CwtIssuanceParameters.cs`
- `src/NCode.Jose.Abstractions/Certificates/X509AnchoredChain.cs`
- [#291](https://github.com/NCodeGroup/Jose/issues/291), [#292](https://github.com/NCodeGroup/Jose/issues/292) and
  [#293](https://github.com/NCodeGroup/Jose/issues/293)
