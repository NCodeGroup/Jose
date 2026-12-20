# 1585. The key type catalog builds a JSON Web Key under its registered key type's rules and reports its descriptor

- **Status:** Accepted (amended by 1592)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

[ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md)
gives `ISecretKeyTypeCatalog` one screen for a JSON Web Key element. A caller that then builds a `JsonWebKey` from the
element resolves its `kty` again with `TryGetByJwkKeyType`, the catalog's lookup of a registered key type
([ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)),
to pick the constructor (`new JsonWebKey(element, descriptor.JwkKeyType)` for a registered type, so the type's own
private members are refused and its thumbprint members known, `new JsonWebKey(element)` otherwise) and to keep the
descriptor that says whether the type suits it. A client-key importer and a provider key-set importer each repeat that
lookup, and each decides alone what a missing or unregistered `kty` gives.

## Decision

**`ISecretKeyTypeCatalog` builds a `JsonWebKey` from an element through the extension member
`TryCreateJsonWebKey(JsonElement element, out JsonWebKey? key, out ISecretKeyTypeDescriptor? descriptor)` of
`SecretKeyTypeCatalogExtensions`: an element of a registered `kty` is built under that key type's rules with its
descriptor, one of another `kty` under the standard rules with none, and one without a `kty` is not a key.**

1. **An extension member, not an interface member.** The signature is
   `bool TryCreateJsonWebKey(JsonElement element, [NotNullWhen(true)] out JsonWebKey? key, out ISecretKeyTypeDescriptor? descriptor)`,
   in the extension block of `SecretKeyTypeCatalogExtensions` beside `ContainsPrivateKeyMaterial`, for ADR-1584
   decision 1's reason: one rule for every catalog. It covers both consumers: a provider key-set importer skips on
   `false` and on a `null` or unsuitable descriptor; a client-key importer refuses an unregistered type by the built
   key's `KeyType` and logs a published one by its `KeyId`.
2. **A registered `kty` is built under that key type's rules.** A `kty` that is a non-empty JSON string and that
   `TryGetByJwkKeyType` resolves to a descriptor whose `JwkKeyType` is not `null` gives
   `key = new JsonWebKey(element, descriptor.JwkKeyType)`; `descriptor` is the resolved one and the result is `true`.
   Another registered type's private member is not private for this type (ADR-1584 decision 2).
3. **An unregistered or unsupported `kty` is built under the standard rules.** A `kty` that is unregistered, or whose
   resolved descriptor has a `null` `JwkKeyType` (a type with no JSON Web Key form is unsupported and counts as
   unregistered, as ADR-1584 decision 3 treats it), is screened by `catalog.ContainsPrivateKeyMaterial(element)`,
   ADR-1584's fail-closed rule. When that passes, `key = new JsonWebKey(element)`, built under the standard rules (the
   standard descriptor for a standard `kty`, otherwise none), `descriptor` is `null` and the result is `true`. A key is
   still built so the caller can report or log it by its `kty` and `kid`; RFC 7517 §5 lets a reader ignore a key it
   doesn't understand.
4. **A missing, non-string or empty `kty` returns `false`.** `key` and `descriptor` are `null` and nothing is thrown.
   Such an element is not a JSON Web Key (RFC 7517 §4.1 requires `kty`), and a set can hold one. This is checked before
   any private-material screen, so `{"sk":"AQ"}` returns `false`; the private screen is ADR-1584's member, which callers
   run first.
5. **Refusals throw `ArgumentException` with `ParamName` `"element"`, each from a named source.** An element that is not
   a JSON object is the extension's own check, as ADR-1584 decision 4. A private member under a registered type's rules
   is the `JsonWebKey(JsonElement, JsonWebKeyTypeDescriptor)` constructor's, which names the first private member and
   never its value
   ([ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)). A
   member any known key type holds private under an unregistered `kty` is the extension's own, which names no member
   because ADR-1584's screen reports none. A `null` catalog throws `ArgumentNullException` (`ParamName` `"catalog"`). A
   catalog whose `TryGetByJwkKeyType` resolves a descriptor whose `JwkKeyType.Name` differs from the `kty` breaks that
   method's contract; the constructor's `ArgumentException` (`ParamName` `"keyTypeDescriptor"`) then propagates
   unchanged, and no test covers it.
6. **Whether a registered type suits the caller stays the caller's check.** `IsAsymmetric` or `PublicKeyImportFormats`
   containing `jwk` is read from the returned descriptor: importers differ (a provider set skips such a key, a client
   set refuses it), and `ISecretKeyTypeDescriptor` already exposes both.
7. **Nothing else changes.** `ContainsPrivateKeyMaterial` stays as ADR-1584 defines it, and `JsonWebKey`'s constructors
   as ADR-1573 defines them.

## Options considered

| Option | Verdict | Reason |
| --- | --- | --- |
| (a) A member of the `ISecretKeyTypeCatalog` interface | Rejected | Each implementation could choose its own rule |
| (b) `JsonWebKey CreateJsonWebKey(element, out descriptor)` that throws for a missing `kty` | Rejected | A set entry without `kty` is data an importer meets, and every importer would catch |
| (c) A `Try` that returns `false` for an unregistered `kty`, without a key | Rejected | An importer reports and logs such a key by its `kty` and `kid` and would read the members again |
| (d) A result type with a status | Rejected | Three outcomes fit `bool` and a nullable descriptor, and a new public type adds no information |
| (e) The extension member `TryCreateJsonWebKey` | Chosen | One rule for every importer, no lookup of its own, and a set with an unknown key type still reads |

## Consequences

- An importer needs no `TryGetByJwkKeyType` of its own, and a `null` descriptor means the type is unregistered or has no
  JSON Web Key form.
- A caller that wants its own error for private material screens with `ContainsPrivateKeyMaterial` first, because a
  refusal here is an exception.
- A key of an unregistered type is built only when no member is one any known type holds private, the fail-closed price
  ADR-1584 names.
- Smell: a caller that calls `TryGetByJwkKeyType` to pick a `JsonWebKey` constructor.

## References

- [ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md):
  The key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails
  closed
  — the screen this one builds on
- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) — the
  `JsonWebKey` constructors and their refusals
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the key type catalog
- RFC 7517 §4.1 and §5 — `kty` is required, and a reader may ignore a key it doesn't understand
- `src/NCode.Jose.Secrets.Abstractions/KeyTypes/SecretKeyTypeCatalogExtensions.cs`
- [#64](https://github.com/NCodeGroup/Jose/issues/64) (this decision)
