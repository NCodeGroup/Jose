# 1686. The JOSE, JWT and SD-JWT parameters and options own their collections and keep a JSON dictionary's order

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1685

## Context

[ADR-1683](1683-the-cose-and-cwt-parameters-and-options-own-their-collections-and-an-anchored-chain-builds-from-the-policy-it-checks.md)
has the COSE and CWT parameters and options copy each collection when it is set. The JOSE, JWT and SD-JWT types a
caller hands the library keep the caller's collections, so the JOSE serializer, the DPoP proof service, the JWT encoder
and validator and the SD-JWT issuer apply what they never checked when the caller changes one between the check and the
use ([#301](https://github.com/NCodeGroup/Jose/issues/301)). `JwtValidationParameters`, the token profiles'
`Validate*Options` and `DPoPAuthenticationOptions` have setters, which the options pattern and the profiles' callbacks
write. A JSON writer writes a dictionary's members in the order it enumerates them, and an
`ImmutableDictionary<string, object>` enumerates by its keys' hash codes, which differ from process to process.

## Decision

**Every parameters and options type of the JOSE, JWT and SD-JWT packages owns its collections, a setter copies as an
`init` accessor does, and a dictionary of JSON members keeps the caller's order.**

1. **The rule of ADR-1683 decision 1.** Each collection of `DPoPProofValidationParameters`, the serializer's
   `JoseSigningOptions`, `JoseSignatureOptions`, `JoseEncryptionOptions` and `JoseRecipientOptions`,
   `JwtEncodingParameters`, `JwtProfileBuilder`, `JwtValidationParameters`, the `Validate*Options`,
   `DPoPAuthenticationOptions`, `SdJwtIssuanceOptions`, `SdJwtPresentationOptions` and `SdJwtKeyBindingRequirement` is
   copied when it is set, and one that isn't nullable refuses `null`. Each property keeps its type.
2. **The copy.** A list, a collection or a sequence of header members is copied into an `ImmutableArray<T>`, and one
   that already is one is kept. A dictionary of JSON members is copied, each time it is set, into a
   `ReadOnlyDictionary<string, object>` over a new ordinal `Dictionary<string, object>`, so a token lists its members
   in the caller's order.
3. **Setters.** A `set` accessor copies as an `init` accessor does, and the token profiles read their options' copies.
4. **No second check.** A reader checks no property for `null` that refuses `null`.
5. **Amends ADR-1685 decision 4.** `JwtProfileBuilder.ExtraSignatureHeaderClaims` is copied by decision 2.
6. **Outside the rule.** The builders' other collections, which `Build()` copies once;
   `JwtValidationParameters.Requirements`; options a host binds at start, such as
   `JoseSerializerOptions.DisabledAlgorithms`; and the values a collection holds.

## Options considered

- **(a) Copying on each call.** Rejected, as ADR-1680 option (d): it allocates on every call.
- **(b) An `ImmutableDictionary<TKey, TValue>` for every dictionary.** Rejected for JSON: the same parameters would
  encode differently in each process. A CBOR writer orders a map itself, so ADR-1683 stands for COSE and CWT.
- **(c) `init` accessors for the settable types.** Rejected: the options pattern and the callbacks set them later.
- **(d) The copies above.** Chosen.

## Consequences

- What the library checks of these types is what it applies and writes, and a token lists its extra members in the
  caller's order.
- Smell: a collection property of these types that keeps the caller's collection, or a JSON dictionary copied into a
  hashed collection.

## References

- `src/NCode.Jose.Abstractions/JoseEncryptionOptions.cs` and the other types decision 1 names
- [#301](https://github.com/NCodeGroup/Jose/issues/301)
