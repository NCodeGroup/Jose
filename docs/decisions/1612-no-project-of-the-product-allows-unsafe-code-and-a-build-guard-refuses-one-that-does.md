# 1612. No project of the product allows unsafe code, and a build guard refuses one that does

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

C# compiles an `unsafe` block, method or type, which reads and writes memory through pointers with no bounds check,
only in a project that sets `AllowUnsafeBlocks` to true; in any other project the compiler refuses it (CS0227). The
OpenSSF Best Practices criterion `dynamic_analysis_unsafe` is N/A for a project that builds no `unsafe` code, and Unmet
for one that does until a dynamic tool, such as a fuzzer, runs that code before each release with a check that detects
memory errors. The Unsafe code check of `docs/best-practices-criteria.md` counts `AllowUnsafeBlocks` set to true in any
project, `.props` or `.targets` file of the repository as `unsafe` code, a test project's included.

No project of the product sets `AllowUnsafeBlocks`, and its code reads binary data through spans and the pooled
buffers and streams of `BufferFactory`
([ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)),
so the criterion is N/A. Only a reader keeps it so: a change that sets the property builds and passes its tests, and
the criterion turns Unmet with no check failing.

[Project-template ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) rule 7
and ADR-1567 decision 5 let a measured hot-path primitive use `stackalloc` and `Unsafe`, which need no unsafe context
when they work on spans and references.

`Directory.Build.targets` holds the product's build guards: each is a target whose error cites its record, and
`build/Test-BuildGuards.ps1` proves each against fixture projects in the gate
([ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 6).

## Decision

**No project of the product sets `AllowUnsafeBlocks`, and the build guard `RejectUnsafeCode` in
`Directory.Build.targets` fails, in every build, a project that sets it to anything but `false`, with a message that
cites this record.**

1. **No unsafe context.** No project compiles an `unsafe` block, method or type. Code that would pin a buffer and read
   it through a pointer reads it through a span, `MemoryMarshal` or a pooled buffer or stream from `BufferFactory`
   (ADR-1567). A hot path keeps the tools of project-template ADR-0112 rule 7 that need no unsafe context: `stackalloc`
   into a span, and `Unsafe`'s methods over references.
2. **Every project.** The guard reads every project, the tests, the benchmark and the analyzers included, because the
   criterion's check counts any project that sets the property. The project BenchmarkDotNet generates when it runs a
   benchmark sets it, but it imports no `Directory.Build.targets` and is no file of the repository.
3. **What it reads.** The guard fails a project whose `AllowUnsafeBlocks` is set to anything but `false`, compared
   without case, as MSBuild compares. MSBuild passes `true`, `yes` and `on` to the compiler as true, so the guard
   refuses every value but `false` and an empty one.
4. **Proved by a check.** `build/Test-BuildGuards.ps1` refuses a `src/` project and a `tests/` project that set the
   property to `true` and a `src/` project that sets it to `yes`, and passes one that leaves it unset and one that sets
   it to `False`, as ADR-1559 decision 6 proves each guard.
5. **Changing it.** Code that needs an unsafe context changes this record first, and brings the dynamic tool that the
   criterion then asks for, run before each release.

## Options considered

- **No guard, with the criterion's check run when the Best Practices answers are updated.** Rejected: a person runs
  it, and a change that sets the property passes every check until then.
- **A guard on shipping projects alone, as `RejectLoggingGeneratorReplacement` is.** Rejected: the criterion's check
  counts a test project that sets the property, so the criterion would turn Unmet with the guard passing.
- **A search for the word `unsafe` in the gate.** Rejected: a string or a comment that holds the word, such as the
  analyzer tests' source text, needs an exception, and the compiler already refuses every `unsafe` block in a project
  without the property.
- **`unsafe` code allowed, with a fuzzer run before each release.** Rejected: no code of the product needs it, and the
  fuzzing job would be a cost with nothing to cover.
- **The build guard `RejectUnsafeCode` on every project (chosen).**

## Consequences

- `dynamic_analysis_unsafe` stays N/A without a person checking the criteria again: a project that allows unsafe code
  fails its build with a message that cites this record.
- A hot path that pointers would make faster stays on spans and references.
- Smell: `AllowUnsafeBlocks` in a project, `.props` or `.targets` file of the repository, or a project of the product
  that sets `ImportDirectoryBuildTargets` to `false`.

## References

- `Directory.Build.targets`, `build/Test-BuildGuards.ps1`
- `docs/best-practices-criteria.md` — `dynamic_analysis_unsafe` and its Unsafe code check
- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — the build guards and how each is proved
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — spans and `BufferFactory`'s pooled buffers
- [Project-template ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) —
  binary data and hot paths
- [#112](https://github.com/NCodeGroup/Jose/issues/112) (cover or remove the unsafe code for `dynamic_analysis_unsafe`)
