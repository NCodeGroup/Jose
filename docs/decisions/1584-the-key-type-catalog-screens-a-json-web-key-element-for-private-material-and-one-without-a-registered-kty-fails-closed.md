# 1584. The key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails closed

- **Status:** Accepted (amended by 1592, 1699)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

[ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)
decision 2 gives `JsonWebKey` one screen for members not yet built into a key,
`JsonWebKey.ContainsPrivateKeyMaterial(element, descriptor)`. It tests the standard private names and the given
descriptor's `PrivateMembers`, the private members a key type registers through its `JsonWebKeyTypeDescriptor`
([ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)), and
its caller resolves the descriptor.
[ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)
makes `ISecretKeyTypeCatalog` the one source of key-type rules, and its `TryGetByJwkKeyType` resolves a `kty`.

A caller that screens an element read from outside, such as a key of a JWK Set a client registers or publishes, or a
provider's published set, must also decide what to do when `kty` is missing, not a string, empty or not registered. Two
callers that decide separately screen the same element differently. The product's eight screening paths (ADR-1573's
Context) refuse an unregistered `kty` before they screen, so they don't meet the question.

## Decision

**`ISecretKeyTypeCatalog` has one screen for a JSON Web Key element, the extension member
`ContainsPrivateKeyMaterial(JsonElement element)` of `SecretKeyTypeCatalogExtensions` in
`NCode.Jose.Secrets.Abstractions`: an element of a registered `kty` is screened by that key type's rules, and any other
element by every private member name the catalog knows.**

1. **An extension member, not an interface member.** An interface member would let each implementation choose its own
   rule, which is the drift this record removes. The extension is one rule over `TryGetByJwkKeyType` and `Descriptors`,
   as `RemoteKeyDescriptorCatalogExtensions` is for remote keys.
2. **A registered `kty` is screened by that key type's rules.** A `kty` that is a non-empty JSON string and that
   `TryGetByJwkKeyType` resolves to a descriptor whose `JwkKeyType` is not `null` is screened by
   `JsonWebKey.ContainsPrivateKeyMaterial(element, descriptor.JwkKeyType)`: the standard private names plus that type's
   own `PrivateMembers`. Another registered type's private name is not private for this type, because the type's rules
   say which of its members are public.
3. **Every other element fails closed.** When `kty` is missing, not a JSON string, empty, or names no registered type, a
   member is private when it is a standard private name (`JsonWebKey.ContainsPrivateKeyMaterial(element, null)`) or a
   `PrivateMembers` name of any registered descriptor's `JwkKeyType`. Members of a type the catalog doesn't know can't
   be told apart, so a name any known type treats as private counts as private. `kty` is read with plain
   `System.Text.Json`, so a number or other non-string `kty` is "not a string".
4. **It throws only for a bad argument.** An element that isn't a JSON object throws `ArgumentException` with
   `ParamName` `"element"`, as `JsonWebKey.ContainsPrivateKeyMaterial` does, and a `null` catalog throws
   `ArgumentNullException`. A caller that ignores a set's non-object entries checks `ValueKind` first.
5. **It returns `bool` and names no member and no value.** Each caller maps the result to its own error.
6. **Nothing else changes.** `JsonWebKey.ContainsPrivateKeyMaterial` stays as ADR-1573 decision 2 defines it, and the
   product's eight screening paths stay as they are: each refuses an unregistered `kty` before it screens, so this rule
   changes nothing for them.

## Options considered

| Option | Verdict | Reason |
| --- | --- | --- |
| (a) A member of the `ISecretKeyTypeCatalog` interface | Rejected | Each implementation could choose its own rule |
| (b) Standard private names alone for an element without a registered `kty` | Rejected | A contributed type's private member passes when `kty` is missing or misspelled |
| (c) Refuse every element without a registered `kty` | Rejected | A set with one key of an unknown type is refused whole, though RFC 7517 §5 lets a reader ignore that key |
| (d) An extension member: the type's rules for a registered `kty`, every known private name otherwise | Chosen | One rule for every caller, fail-closed, and a set with an unknown key type still reads |

## Consequences

- Callers that guard different trust boundaries share one rule: a client-key importer and a provider key-set importer
  screen the same element the same way.
- An element of an unknown type whose public member shares a name with a registered type's private member is reported
  private. That is the fail-closed price, and only a contributed key type adds names beyond the standard ones.
- The cost is one scan of the members per registered descriptor for an element without a registered type.
- Smell: a caller that reads `kty` and calls `JsonWebKey.ContainsPrivateKeyMaterial` itself for an element from outside.

## References

- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) —
  decision 2, the screen this one builds on
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the key type catalog
- [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md) — the
  JWK package and its key type descriptors
- RFC 7517 §5 — a reader may ignore a key it doesn't understand
- `src/NCode.Jose.Secrets.Abstractions/KeyTypes/SecretKeyTypeCatalogExtensions.cs`
- [#62](https://github.com/NCodeGroup/Jose/issues/62) (this decision)
