# 1641. Every shipping package is trim and AOT compatible unless its readme says otherwise, and JSON type information comes from the options' resolver

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

`PublishTrimmed`, which `PublishAot` implies, sets `JsonSerializerIsReflectionEnabledByDefault` to `false`, so
`System.Text.Json` refuses to serialize through options without a `TypeInfoResolver` (Microsoft Learn, Breaking change:
PublishTrimmed projects fail reflection-based serialization, read 2026-12-13). `IsAotCompatible` set to `true` defaults
`IsTrimmable` and the trim, single-file and AOT analyzers to `true` (Microsoft Learn, Native AOT deployment overview,
read 2026-12-13), and a warning fails the build
([project-template ADR-0100](project-template/0100-warnings-are-errors-in-every-project.md)).

With the property set, the build of `NCode.Jose.Abstractions`, `NCode.Jose`, `NCode.Jose.Json`, `NCode.Jose.Time` and
`NCode.Jwk` reports `IL2026` and `IL3050` at each `JsonSerializer` call that passes options without type information,
in `ObjectJsonConverter`, `JoseSerializer` and `JsonWebKey`, and nothing else (build of 2026-12-13).
`JsonSerializerOptions.Default` and the `DefaultJsonTypeInfoResolver` constructor report the same, so a reflection
fallback needs a suppression. `IJoseSerializer` and `JoseEncoder` take a payload of any type and, optionally, the
caller's `JsonSerializerOptions`.

## Decision

**Every package under `src/` sets `IsAotCompatible` unless its readme says which public API needs reflection or dynamic
code and why; a finding is fixed in code, and every JSON call takes its type information from a source-generated
context or from the resolver of the options in play.**

1. **The property.** Each shipping package sets `IsAotCompatible` to `true` in its project file: the core packages in
   #138, `NCode.Jwt.AspNetCore` in #126
   ([ADR-1626](1626-the-aspnet-core-package-is-trim-and-aot-compatible-and-its-options-are-set-in-code-and-validated-without-reflection.md)),
   the others in #139, and a new package in the story that creates it.
2. **Fixed, never suppressed.** No package holds an `UnconditionalSuppressMessage`, a `#pragma warning disable` of an
   `IL` warning or an `IL` code in `NoWarn`. A finding no code fix removes is annotated with `RequiresUnreferencedCode`
   or `RequiresDynamicCode` and its reason, and only when a public API needs such an annotation does its package leave
   `IsAotCompatible` out and say which API and why in its readme's `## Trimming and Native AOT` section.
3. **JSON through type information.** Every `JsonSerializer` call passes a `JsonTypeInfo`, from a source-generated
   context or from `GetTypeInfo` of the options in play after `MakeReadOnly()`, never options alone.
4. **The product's own options.** `JoseSerializerOptions.JsonSerializerOptions` resolves its types from the internal
   source-generated `JoseJsonSerializerContext` alone, which lists every type the product writes or reads in a JOSE
   header or payload, with no reflection fallback.
5. **A caller's own type.** A caller that encodes or decodes a type of its own adds a resolver that supplies it, such as
   its own source-generated context, to the `TypeInfoResolverChain` of those options, or passes options whose resolver
   supplies it; an application that doesn't trim may add `DefaultJsonTypeInfoResolver`. Options without a resolver
   throw `InvalidOperationException`, and a type no resolver supplies `NotSupportedException`.
6. **The object graph.** `ObjectJsonConverter` reads an object or array, and writes a value by its runtime type,
   through the type information the options in play resolve.
7. **The proof.** `tests/NCode.Jose.AotSmoke`, with `PublishAot` and reflection-based JSON off, signs and verifies a
   JWS, encrypts and decrypts a JWE, and writes and reads a JWK Set; `build/Test-AotSmoke.ps1` publishes it, every
   warning an error, runs it and checks its exit code and output, and CI's `build-and-test` job runs the script after
   the gate, on a runner with the native toolchain.

## Options considered

- **(a) A reflection fallback behind a suppression.** Rejected: it hides the finding, and a trimmed application still
  fails for a type the trimmer removed.
- **(b) `RequiresUnreferencedCode` on the generic payload members.** Rejected: every package and application calls
  them, so each would warn, and `NCode.Jose.Abstractions` would leave `IsAotCompatible` out.
- **(c) A public source-generated context that callers chain.** Rejected: its generated members would be public API
  for metadata the product's own options already hold.
- **(d) The options' resolver, with the product's own types in an internal context.** Chosen.

## Consequences

- A trimmed or native AOT application uses the core packages without a warning from them.
- An application that encodes a type of its own through the default options adds a resolver for it, even when it
  doesn't trim.
- Smell: a suppression of an `IL` warning, or a `JsonSerializer` call that passes options without a `JsonTypeInfo`.

## References

- `src/NCode.Jose/JoseJsonSerializerContext.cs`, `tests/NCode.Jose.AotSmoke/` and `build/Test-AotSmoke.ps1`
- [#138](https://github.com/NCodeGroup/Jose/issues/138) (this decision) and
  [#139](https://github.com/NCodeGroup/Jose/issues/139)
