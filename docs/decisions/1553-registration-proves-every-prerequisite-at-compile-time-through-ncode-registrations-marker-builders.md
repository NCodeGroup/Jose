# 1553. Registration proves every prerequisite at compile time through NCode.Registration's marker builders

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

Each package of the product registers its own services, and several are opt-in packages that only work over another
package's services: `NCode.Jose.EdDsa` and `NCode.Jose.Secp256k1` over the JOSE library, `NCode.Jwt.SdJwt` over the JWT
library, and the remote key providers over the key model. An implementation package references only abstractions
([project-template ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md)), so no
package sees whether another's registration ran, and an opt-in package added to a host that never registered the
library under it fails late, at resolution or on first use.

[NCodeGroup/identity ADR-1069](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1069-di-registration-proves-every-prerequisite-at-compile-time-through-marker-builders.md)
proves such prerequisites at compile time through marker builders, and
[NCodeGroup/identity ADR-1541](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1541-the-registration-builder-is-ncode-registration-a-standalone-package-in-a-repository-of-its-own.md)
makes the builder the standalone package `NCode.Registration`, which the product references
([ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md)
decision 3). At NCodeGroup/identity `v0.7.4` the product's markers are `SecretsLibrary`, `JoseLibrary`, `JwtLibrary`,
`CoseLibrary` and `CwtLibrary`, each in its library's `.Abstractions` package (read 2026-12-05).

## Decision

**Every registration of the product goes through `NCode.Registration`'s `IServiceBuilder<TMarker>`. A library layer or
an opt-in package is an extension on the builder of the library it requires, so a missing prerequisite or a wrong order
is a compile error, never a runtime check.**

1. **Markers.** A marker is an empty `readonly struct` that implements `IRegistrationMarker<TMarker>`, in its library's
   `.Abstractions` package, so a consumer of the abstractions can name the builder. A library's registration creates
   its builder with `NewBuilder<TMarker>()`, which registers the marker.
2. **The chain.** `AddSecretsLibrary()` is the chain root, an extension on `IServiceCollection` that returns
   `IServiceBuilder<SecretsLibrary>`. `AddJoseLibrary()` extends `IServiceBuilder<SecretsLibrary>`; `AddJwtLibrary()`
   and `AddCoseLibrary()` extend `IServiceBuilder<JoseLibrary>`; `AddCwtLibrary()` extends
   `IServiceBuilder<CoseLibrary>`. Each returns its own library's builder.
3. **Opt-in packages.** An opt-in package's registration extends the builder of the library it augments and returns
   that builder, minting no marker of its own: `AddEdDsa()` and `AddSecp256k1()` on `IServiceBuilder<JoseLibrary>`,
   `AddSdJwt()` on `IServiceBuilder<JwtLibrary>`, and each remote key provider's `Add…RemoteKeyProvider()` and
   `Add…RemoteKeyProviderIfConfigured()` on `IServiceBuilder<SecretsLibrary>`.
4. **A second prerequisite is a required builder parameter.** A registration that needs a second library takes that
   library's `IServiceBuilder<…>` as a required parameter, used only as a compile-time witness, and returns its
   receiver. A marker value is never the witness, because any caller can `default` an empty struct; only the builder a
   prerequisite's registration returned proves that it ran.
5. **A bare collection only for a registration that stands alone.** A registration that does the right thing when it
   is the only one registered extends `IServiceCollection`; one that hooks or consumes another library's services
   extends that library's builder.
6. **Names.** A package's main registration class is `DefaultRegistration`, and another receiver shape goes in a
   sibling `…Registration` class, such as `JwtValidationHandlerRegistration` and `CoseLibraryRegistration`, because one
   static class holds one `extension(...)` receiver (CA1708). Every registration uses `TryAdd*`.
7. **Composition.** The application's host is the composition root: it references the implementation packages and
   chains their registrations. At runtime there is one flat `IServiceCollection`; the builders exist only while
   registering.

## Options considered

- **A bare `IServiceCollection` for every registration.** Rejected: an opt-in package binds silently against an absent
  library and fails far from the cause.
- **A prerequisite check at startup.** Rejected: it defers an avoidable mistake to run time and depends on order.
- **A composite `IServiceBuilder<T1, T2>` receiver.** Rejected: a required builder parameter proves the same at compile
  time without a second builder type or a combinator.
- **A marker value as the parameter.** Rejected: an empty struct any caller can `default` proves nothing.
- **Marker builders over one flat collection (chosen).**

## Consequences

- Adding an opt-in package to a host that lacks its library fails to compile.
- A host's registrations read in dependency order at the call site.
- A seam registered after its dependent is not checked at compile time and fails at resolution.
- Smell: an opt-in package that registers on `IServiceCollection`, or a marker outside an `.Abstractions` package.

## References

- [NCodeGroup/identity ADR-1069](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1069-di-registration-proves-every-prerequisite-at-compile-time-through-marker-builders.md)
  — the rule this record takes
- [NCodeGroup/identity ADR-1541](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1541-the-registration-builder-is-ncode-registration-a-standalone-package-in-a-repository-of-its-own.md)
  — the `NCode.Registration` package
- [ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md):
  The product's code arrives as a copy of NCodeGroup/identity at a release tag, and its history stays there
  — the reference to `NCode.Registration`
- [project-template ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md) — the
  composition root
- [#13](https://github.com/NCodeGroup/Jose/issues/13) (this decision)
