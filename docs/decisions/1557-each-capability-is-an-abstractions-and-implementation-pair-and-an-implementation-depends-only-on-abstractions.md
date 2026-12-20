# 1557. Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions

- **Status:** Accepted (amended by 1621)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

A consumer implements, decorates or replaces one capability of the product by taking one package pair, so a package
that mixes capabilities makes a consumer take several to replace one, and an implementation that references another
implementation drags that one's dependencies along
([project-template ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md),
[project-template ADR-0133](project-template/0133-abstractions-are-framework-free-and-tiered.md)).
[NCodeGroup/identity ADR-1500](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1500-every-package-names-one-capability-under-the-ncode-identity-prefix-as-an-abstractions-and-implementation-pair.md)
gives each capability an `.Abstractions` package and an implementation beside it, and
[ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
names the product's packages and holds that the pair rule fits any NCode product.

At NCodeGroup/identity `v0.7.4` the product's nineteen packages are five pairs, `NCode.Jose.Secrets.Abstractions` and
`NCode.Jose.Secrets`, `NCode.Jose.Abstractions` and `NCode.Jose`, `NCode.Jwt.Abstractions` and `NCode.Jwt`,
`NCode.Cose.Abstractions` and `NCode.Cose`, and `NCode.Cwt.Abstractions` and `NCode.Cwt`; three foundation packages,
`NCode.Jose.Json`, `NCode.Jose.Time` and `NCode.Jwk`; and six opt-in packages, `NCode.Jose.EdDsa`,
`NCode.Jose.Secp256k1`, `NCode.Jwt.SdJwt`, `NCode.Jose.Secrets.AwsKms`, `NCode.Jose.Secrets.AzureKeyVault` and
`NCode.Jose.Secrets.GoogleCloudKms`. No implementation project references another implementation project, and none
has a `FrameworkReference` (read 2026-12-05).

## Decision

**Each capability of the product ships an `.Abstractions` package of contracts and an implementation package beside it.
An implementation depends only on abstractions, foundation packages and allowed packages, `NCode.Registration` among
them, never on another implementation, and an opt-in package implements another capability's contracts.**

1. **Pairs.** A capability's `.Abstractions` package holds its contracts and data, its registration marker
   ([ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)),
   and the form rules of the values its contracts carry, pure checks and builders over the BCL and `NCode.Buffers`, so
   every implementation applies one rule. It holds no service logic. The implementation shares its namespace, so a pair
   is one namespace across two assemblies (ADR-1538 decision 5).
2. **Implementations depend on abstractions.** An implementation references `.Abstractions` packages, foundation
   packages and the allowed packages of ADR-1549 decision 6, `NCode.Registration` among them, and collaborates with
   another capability through its abstractions resolved from DI. It never references another implementation project.
   It registers with `TryAdd*` from its `DefaultRegistration`,
   and its default type is named as
   [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md) says. The
   application's host is the composition root that references and wires the implementations.
3. **Foundation packages.** `NCode.Jose.Json` (the JSON value model and its helpers), `NCode.Jose.Time` (the
   whole-second time helpers) and `NCode.Jwk` (the JSON Web Key model) hold the building blocks every package shares,
   and any package of the product may reference them. A foundation package references only other foundation packages
   and allowed packages. A building block becomes a foundation package only when a second package of the product
   consumes it; one that a single package consumes belongs in that package.
4. **Opt-in packages.** A package that adds implementations to a capability, such as algorithms, key types and curves
   (`NCode.Jose.EdDsa`, `NCode.Jose.Secp256k1`), remote key providers (`NCode.Jose.Secrets.AwsKms`,
   `NCode.Jose.Secrets.AzureKeyVault`, `NCode.Jose.Secrets.GoogleCloudKms`) or a protocol over a library
   (`NCode.Jwt.SdJwt`), is an implementation package named under what it extends (ADR-1538
   decision 3) and references only abstractions, foundation packages and allowed packages, as decision 2 says. Its own
   contracts, such as `NCode.Jwt.SdJwt`'s `ISdJwtIssuer` and `ISdJwtHolder`, stay in it while no other package of the
   product consumes them, and move to an `.Abstractions` package of their own when a second package does.
5. **Framework-free.** No package of the product carries a `FrameworkReference`, such as ASP.NET Core's; the check of
   [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
   decision 6 fails one.
6. **Names and placement.** No package is named for who uses it (`.Common`, `.Shared`, `.Utilities`, `.Helpers`).
   Shared code lives in a public package, never in linked source, and a type lives in the package whose capability it
   is.

## Options considered

- **Contract and implementation in one package.** Rejected: a consumer of the contract also takes the implementation
  and its dependencies.
- **Implementations that reference each other.** Rejected: transitive dependencies, a boundary that means nothing, and
  implementations that cannot be replaced one at a time.
- **Linked shared source.** Rejected: every consumer compiles its own copy.
- **A `.Common` package.** Rejected: it is named for who uses it, not for a capability.
- **One package for the whole product.** Rejected: a consumer cannot take or replace one capability.
- **Pairs, with foundation and opt-in packages (chosen).**

## Consequences

- A consumer replaces one capability by registering its own implementation of the pair's contracts before the
  library's `TryAdd*` registration.
- The reference graph of implementations is a flat fan-out from the host.
- Smell: an implementation project that references another implementation, a foundation package only one package
  consumes, a package named for its user, or an opt-in package whose contracts a second package references.

## References

- [NCodeGroup/identity ADR-1500](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1500-every-package-names-one-capability-under-the-ncode-identity-prefix-as-an-abstractions-and-implementation-pair.md)
  — the rule this record takes
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product's package names and namespaces
- [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md),
  [ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md) and
  [ADR-0133](project-template/0133-abstractions-are-framework-free-and-tiered.md) — the template's package rules
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the allowed packages
- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — the registration markers
- [#13](https://github.com/NCodeGroup/Jose/issues/13) (this decision)
