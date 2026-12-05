# 1554. Vocabularies are open unless provably closed

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

The product is extended by registration: a package adds algorithms, key types, curves, ECDH key agreements, digest
algorithms or validation handlers to strategy collections
([ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md)). An `enum`
closes a vocabulary: its members are fixed at compile time, a `[Flags]` enum also fixes the meaning of every
combination, and code that `switch`es over the members closes the behavior even when the names are strings.
[NCodeGroup/identity ADR-1150](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1150-vocabularies-are-open-unless-provably-closed.md)
keeps every vocabulary open unless it is provably closed.

At NCodeGroup/identity `v0.7.4` the product's open vocabularies are `public const string` names in static classes, such
as `AlgorithmCodes`, `JoseClaimNames`, `JsonWebKeyTypes`, `SecretKeyImportFormats` and `SdJwtDigestAlgorithms`. Its
public enums are eight, and none is `[Flags]` (read 2026-12-05).

## Decision

**Every vocabulary of the product is open by default. A closed construct is allowed only when the vocabulary is provably
closed.**

1. **An open vocabulary is names plus registrations.** Its members are `public const string` names in a static class,
   compared ordinally and documented as the known values, so a consumer or another package extends it by registering,
   never by editing the library. A member that carries behavior or relationships is registered data or a strategy,
   contributed through `ICollectionDataSource<T>` or a strategy collection and resolved by name through a catalog that
   validates the whole set when it is composed, such as duplicate names and dangling references. Input that names an
   unregistered member is rejected, not ignored.
2. **An `enum` needs a three-part justification.** The reviewer can state that:
    1. the members are fixed by something that cannot grow without this library changing: a finite enumeration of an
       external specification the library implements in full, the outcome set of an operation the library owns, or a
       mirror of a framework type;
    2. no package other than this one could ever need another member; and
    3. another member would require a change to this library anyway.
3. **Relationships and behavior are never encoded over a vocabulary.** No `[Flags]` over a vocabulary that may grow; no
   `switch`, mask or hard-coded chain for its hierarchy, compatibility or order; no exhaustive `switch` to choose
   behavior. A catalog derives relationships from registered data, and behavior dispatches to the registered strategy.
4. **A persisted or wire value is its name,** never an ordinal, so a reader that meets an unknown member fails closed by
   name instead of misreading a number.
5. **The enums that pass.** `AlgorithmType` mirrors the four JOSE algorithm registries of RFC 7518, signature, key
   management, content encryption and compression, and the algorithms inside each registry are open names.
   `JoseSerializationFormat` lists the serializations RFC 7515 and RFC 7516 define. `CoseMessageType` and
   `CoseAlgorithmKind` mirror RFC 9052. `CoseKeyParameterEncoding` lists the forms a JSON Web Key member gives a
   COSE_Key parameter, a byte string or a curve, because a COSE_Key is imported through the registered key types, which
   read a JSON Web Key. `ObjectJsonDateStringHandling`, `ObjectJsonIntegerHandling` and `ObjectJsonRealHandling` are
   options of `ObjectJsonConverter`, and each member is a branch of that converter.

## Options considered

- **Ask whether the package owns today's members.** Rejected: it closes a set that another package then cannot extend
  without editing the abstractions.
- **No enum on the public surface.** Rejected: a closed set, such as a specification's fixed list or the options of one
  converter, gains exhaustiveness checks and type safety from an enum, and strings would add validation with no
  extensibility to show for it.
- **A typed name wrapper per vocabulary as the default.** Rejected: it adds a type per vocabulary without adding
  openness; a wrapper stays available where a signature would otherwise confuse two name parameters.
- **Open by default, with an enum as a justified exception (chosen).**

## Consequences

- A vocabulary the product adds starts open; closing it is an exception a reviewer can justify in three sentences.
- A vocabulary of registered values is closed to unregistered input, which differs from a closed type.
- Persisted and wire values are names.
- Smell: an enum member added for another package, or a `switch` over names that grows with each extension.

## References

- [NCodeGroup/identity ADR-1150](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1150-vocabularies-are-open-unless-provably-closed.md)
  — the rule this record takes
- [ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md) — the
  strategy collections an open vocabulary registers into
- RFC 7515, RFC 7516, RFC 7518 and RFC 9052 — the specifications behind the enums that pass
- [#13](https://github.com/NCodeGroup/Jose/issues/13) (this decision)
