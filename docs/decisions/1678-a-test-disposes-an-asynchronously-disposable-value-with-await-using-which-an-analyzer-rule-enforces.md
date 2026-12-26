# 1678. A test disposes an asynchronously disposable value with await using, which an analyzer rule enforces

- **Status:** Accepted (amended by 1723)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1549

## Context

[`.github/instructions/csharp-tests.instructions.md`](../../.github/instructions/csharp-tests.instructions.md), which
the project template owns, says to dispose a real service provider with `await using`: a synchronous `Dispose()` of a
`ServiceProvider` throws `InvalidOperationException` for a service it holds that implements only `IAsyncDisposable`,
and calls `Dispose()`, never `DisposeAsync()`, on one that implements both
([`ServiceProviderEngineScope.cs`](https://github.com/dotnet/runtime/blob/release/10.0/src/libraries/Microsoft.Extensions.DependencyInjection/src/ServiceLookup/ServiceProviderEngineScope.cs),
`dotnet/runtime` branch `release/10.0`, read 2026-12-14). Nothing checks that rule. A banned-API entry for
`ServiceProvider.Dispose`
([project-template ADR-0102](project-template/0102-disallowed-apis-are-banned-at-build-time.md)) reports an explicit
call, but not the disposal a `using` declaration or statement makes.

Any type that implements both `IDisposable` and `IAsyncDisposable`, such as `AsyncServiceScope`, a `Stream` or a
`Utf8JsonWriter`, gives asynchronous code its `DisposeAsync()` to call. A test is free to be asynchronous: xUnit runs a
test method that returns `Task`, which the analyzer rules `NCJ0002` and `NCJ0003` exempt as a framework contract. The
packages under `src/` dispose streams and JSON writers synchronously in their synchronous members, such
as the serializers of `NCode.Jose` and `NCode.Jwk`, and the benchmarks measure synchronous members.

`analyzers/NCode.Jose.Analyzers` holds copies of NCodeGroup/identity's rules, each keeping identity's number under the
`NCJ` prefix (ADR-1549 decision 2); identity's analyzer numbers its rules up to `NCID0006`
([`analyzers/NCode.Identity.Analyzers`](https://github.com/NCodeGroup/identity/tree/main/analyzers/NCode.Identity.Analyzers),
read 2026-12-14).

## Decision

**A test disposes a value whose type implements `IAsyncDisposable` with `await using` or `DisposeAsync()`, and the
analyzer rule `NCJ0007` fails the build on a synchronous disposal of one.**

1. **Rule.** `NCJ0007`, an error, reports a `using` declaration or `using` statement without `await` whose variable or
   expression has a type that is or implements `IAsyncDisposable`, and a call to such a value's parameterless
   `Dispose()`, through a cast to `IDisposable` or a null-conditional call too. It reads the value's static type, so a
   value held as `IDisposable` alone escapes it.
2. **Scope.** The rule binds tests only: `.editorconfig` turns it off for `src/**/*.cs` and `benchmarks/**/*.cs`, as it
   turns `NCJ0006` off for tests and benchmarks.
3. **Every asynchronously disposable type.** The rule names no type, so it covers `ServiceProvider`,
   `AsyncServiceScope`, a host and a stream alike, and keeps no list in step with the packages the tests take.
4. **Number.** The analyzer's own rules, which copy no rule of identity's, take numbers from `NCJ0007`, above identity's
   `NCID0006`, so an `NCJ` number below 7 still names the identity rule it copies. This amends ADR-1549, whose analyzer
   holds only copies of identity's rules.
5. **Exceptions.** A test that checks a type's synchronous `Dispose()` itself disables `NCJ0007` at that call with a
   `#pragma warning disable NCJ0007` and `restore` pair and its reason, as ADR-1549 decision 4 sets for `RS0030`. A test
   class that holds such a value disposes it in `IAsyncLifetime.DisposeAsync()`, since xUnit v2 never calls a test
   class's `IAsyncDisposable.DisposeAsync()`.

## Options considered

- **A banned-API entry for `ServiceProvider.Dispose`.** Rejected: `RS0030` reports an explicit call, never the disposal
  a `using` makes.
- **A rule for `ServiceProvider` alone.** Rejected: `AsyncServiceScope` and a host carry the same hazard, and a list of
  types needs upkeep as the tests take packages.
- **The rule in production code too.** Rejected: the packages dispose streams and JSON writers in synchronous members,
  which have no `await` to give.
- **The template's prose only.** Rejected: ten synchronous disposals of a `ServiceProvider` passed review in
  `tests/NCode.Jwt.AspNetCore.Tests`.
- **Every asynchronously disposable type, in tests (chosen).**

## Consequences

- A test that disposes a stream or a JSON writer awaits its disposal, and a synchronous test that holds one becomes
  asynchronous.
- A value held as `IDisposable` alone escapes the rule.
- Smell: a `#pragma warning disable NCJ0007` without its reason, or a test helper that returns an asynchronously
  disposable value as `IDisposable`.

## References

- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the analyzer, its copied rules and the `RS0030` exception form
- [project-template ADR-0102](project-template/0102-disallowed-apis-are-banned-at-build-time.md) — banned APIs
- [`analyzers/NCode.Jose.Analyzers/SynchronousDisposalAnalyzer.cs`](../../analyzers/NCode.Jose.Analyzers/SynchronousDisposalAnalyzer.cs)
  — the rule
- [#272](https://github.com/NCodeGroup/Jose/issues/272) (this decision)
