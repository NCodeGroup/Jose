# 1662. Every await under src takes ConfigureAwait(false), which CA2007 enforces, except in the ASP.NET Core package

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group

## Context

The packages under `src/` are libraries: `IJoseSerializer`, `IJwtValidator`, `ICoseSerializer`, the discovery sources
and the DPoP handler are services any application resolves, a WPF, Windows Forms or .NET MAUI application's included,
whose UI thread has a `SynchronizationContext`. `.github/instructions/csharp.instructions.md` asks a library that such
an application may consume for `ConfigureAwait(false)` on every `await`, and code that runs only under ASP.NET Core or
the generic host for none, since neither installs a `SynchronizationContext`. `NCode.Jwt.AspNetCore` runs only under
ASP.NET Core
([ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md)).

Code analysis rule CA2007 reports an await of a `Task` or `ValueTask` without `ConfigureAwait`, an `await using` and
an await in a lambda included. It is off by default in .NET 10, and its documentation says it is meant for libraries
and that under ASP.NET Core, which has no `SynchronizationContext`, `ConfigureAwait` changes nothing (read
2026-12-14). Its code fix appends `.ConfigureAwait(false)`, and `dotnet format analyzers --diagnostics CA2007` applies
it. The build runs the .NET analyzers at `latest-recommended`, which leaves CA2007 off, with warnings as errors.
NCodeGroup/Secrets, whose packages NCode.Jose references, enforces the same rule with CA2007
([NCodeGroup/Secrets ADR-1603](https://github.com/NCodeGroup/Secrets/blob/v1.0.1/docs/decisions/1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
decision 4).

## Decision

**Every `await` in a package under `src/`, in a lambda included, takes `ConfigureAwait(false)`, and `.editorconfig`
sets CA2007 to `error` for `src/**/*.cs`; `NCode.Jwt.AspNetCore`, which runs only under ASP.NET Core, and the code
under `tests/` and `benchmarks/` await without it.**

1. **The rule.** Each `await` of a `Task` or `ValueTask` under `src/` appends `.ConfigureAwait(false)`. An
   `await using` disposes through it: the disposable is held in a local, and an `await using` declaration of its
   own takes `local.ConfigureAwait(false)`, so the local keeps its type.
2. **The enforcement.** `.editorconfig` sets `dotnet_diagnostic.CA2007.severity = error` for `[src/**/*.cs]`, so an
   await without it fails the build.
3. **The ASP.NET Core package.** A later section sets CA2007 to `none` for `[src/NCode.Jwt.AspNetCore/**.cs]`: the
   package runs only under ASP.NET Core, and its awaits take no `ConfigureAwait`. The section names `**.cs`, since
   the analyzers read `<folder>/**/*.cs` as the files in the folder's subfolders alone, not those directly in it.
4. **Tests and benchmarks.** Code under `tests/` and `benchmarks/`, the site's samples included, awaits as
   application code does, and CA2007 stays off there.

## Options considered

- **A rule of the repository's own analyzer, `analyzers/NCode.Jose.Analyzers`
  ([ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)).**
  Rejected: CA2007 ships with the SDK's analyzers, reports the same awaits and has a code fix; a copy would be kept
  in step by hand.
- **The rule in prose, checked by review.** Rejected: a review misses an await in a helper or a lambda, and nothing
  fails the build.
- **`ConfigureAwait(false)` on the public entry points alone.** Rejected: each await captures the context on its
  own, so one await without it, inside a helper or a lambda, resumes on the caller's context.
- **No `ConfigureAwait`, with the packages declared host-only.** Rejected: nothing limits the packages to ASP.NET Core
  or the generic host, and a UI application that blocks on a call deadlocks on the captured context.
- **CA2007 in `NCode.Jwt.AspNetCore` too.** Rejected: the package runs only under ASP.NET Core, where the call
  changes nothing, and the C# instructions keep it out of such code.
- **CA2007 as an error under `src/`, with the ASP.NET Core package exempt.** Chosen.

## Consequences

- A UI application that awaits a call into the packages resumes on its UI thread, while the packages' own
  continuations run on the thread pool.
- A package under `src/` that runs only under ASP.NET Core takes the `none` section under a record that amends this
  one.
- Smell: an `await` under `src/` behind a `#pragma` or another suppression of CA2007, or a `none` section for a
  package that runs outside ASP.NET Core.

## References

- `.editorconfig` — CA2007 for `src/**/*.cs` and `src/NCode.Jwt.AspNetCore/**.cs`
- `.github/instructions/csharp.instructions.md` — the `ConfigureAwait` rule
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the repository's own analyzer rules
- [ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md):
  ASP.NET Core support is the opt-in package NCode.Jwt.AspNetCore, the only package that references ASP.NET Core
  — the ASP.NET Core package
- [NCodeGroup/Secrets ADR-1603](https://github.com/NCodeGroup/Secrets/blob/v1.0.1/docs/decisions/1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  decision 4 — the same rule in the key model's packages
- [CA2007: Do not directly await a Task](https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2007),
  read on 2026-12-14
- [#179](https://github.com/NCodeGroup/Jose/issues/179) and [#232](https://github.com/NCodeGroup/Jose/issues/232)
  (this decision)
