# 1552. Behavior is a service or a strategy collection, and the product has no mediator seam

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

[project-template ADR-0103](project-template/0103-behavior-is-a-service-a-strategy-collection-or-a-mediator.md)
chooses a behavior's shape by one question and a ladder: a capability the caller calls for an answer is a service, a set
of independent implementations the caller iterates or selects from is a strategy collection, and a pipeline seam whose
sender must not know its handlers is a mediator, which a project adopts only when such a seam exists.
[NCodeGroup/identity ADR-1001](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1001-behavior-is-a-service-a-strategy-collection-or-a-mediator-seam-chosen-by-one-ladder.md)
applies that ladder to code that has all three shapes.

The product's code at NCodeGroup/identity `v0.7.4` has two of them (read 2026-12-05). Its services are registered with
`TryAddSingleton`, such as `IJoseSerializer` with `JoseSerializer`, `IAlgorithmCollectionProvider` with
`DefaultAlgorithmCollectionProvider` and `ICredentialSelector` with `DefaultCredentialSelector`. Its strategy
collections are registered with `TryAddEnumerable` or `TryAddEnumerableInstance`, such as
`ICollectionDataSource<Algorithm>`, `IEcdhKeyAgreement`, `ISecretKeyTypeDescriptor`,
`EccSignatureAlgorithmSpecification` and `IJwtValidationHandler`. No project of the product references a mediator, and
the allowed packages of
[ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
decision 6 hold none.

## Decision

**The product's behavior is a service by default and a strategy collection when its set is open, chosen by
project-template ADR-0103's ladder as NCodeGroup/identity ADR-1001 applies it, and the product has no mediator seam.**

1. **Service.** A capability the caller calls for an answer is an interface with one default implementation, named as
   [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md) says and
   registered with `TryAddSingleton`, so a consumer's earlier registration wins. The caller consumes the return value.
2. **Strategy collection.** A set that a package or a consumer extends, such as algorithms, key types, ECDH key
   agreements and JWT validation handlers, is registered with `TryAddEnumerable`, or as an instance with
   `TryAddEnumerableInstance`, and the caller iterates the implementations or selects one itself. Fan-out the caller
   owns, with no ordering, pre- or post-processing or unified exception handling, is a strategy collection.
3. **No mediator.** The product is a library its caller calls for an answer, and it has no request pipeline whose
   sender must not know the handlers. A seam that needs ordering, pre- and post-processing or many contributors
   mutating one result starts with a record of its own that names the mediator library, as project-template ADR-0103
   requires, and adds that library to ADR-1549 decision 6's allowed packages.

## Options considered

- **Every extension point a mediator command.** Rejected: the product's callers call for an answer, a dispatch that
  hides the handler gains them nothing, and no mediator package is allowed.
- **Every behavior a directly injected service.** Rejected: a set that packages extend, such as the algorithms and key
  types `NCode.Jose.EdDsa` adds, would become a `switch` that only a library change extends.
- **A service or a strategy collection, by the ladder (chosen).**

## Consequences

- An opt-in package extends the product by registering into its strategy collections, as `NCode.Jose.EdDsa` registers
  a key type, algorithms and an ECDH key agreement.
- A seam that needs a mediator starts with a record, never with a package reference.
- Smell: a `switch` over key types, curves or algorithms inside one class, or a mediator package referenced by a
  project of the product.

## References

- [project-template ADR-0103](project-template/0103-behavior-is-a-service-a-strategy-collection-or-a-mediator.md) —
  the ladder
- [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md) — the
  default implementation's name
- [NCodeGroup/identity ADR-1001](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1001-behavior-is-a-service-a-strategy-collection-or-a-mediator-seam-chosen-by-one-ladder.md)
  — the rule this record takes
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the allowed packages
- [#13](https://github.com/NCodeGroup/Jose/issues/13) (this decision)
