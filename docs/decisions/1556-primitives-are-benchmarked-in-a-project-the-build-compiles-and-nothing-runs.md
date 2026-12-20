# 1556. Primitives are benchmarked in a project the build compiles and nothing runs

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

[project-template ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) rule 7
lets the inner loops of a measured hot-path primitive trade readability for speed, justified by a benchmark. The field,
scalar and group arithmetic of `NCode.Jose.EdDsa` is such a primitive. Those types are `internal`, and the public
`EdDsaSignatureAlgorithm` cannot isolate one operation, such as a field multiplication, so a measurement needs a project
that sees the internals without shipping them.
[NCodeGroup/identity ADR-1386](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1386-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)
measures them in `benchmarks/NCode.Jose.EdDsa.Benchmarks`, a BenchmarkDotNet project that arrives here with the
product's code
([ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md)
decision 2).

## Decision

**A primitive is measured in a benchmark project of its own, which the build compiles and nothing runs.**

1. **A package's benchmarks are a BenchmarkDotNet console project,** `benchmarks/<Package>.Benchmarks/`, listed in the
   repository's solution. `benchmarks/Directory.Build.props` imports the root `Directory.Build.props` and sets
   `IsPackable` to `false`, so it never packs. `NCode.Jose.EdDsa.Benchmarks` is such a project.
2. **The build compiles it and nothing runs it.** The Definition of Done's Build stage, `./build/dod.ps1`, builds the
   solution, so a primitive's signature change that breaks a benchmark fails the build. Its Test stage runs only test
   projects, and no workflow runs a benchmark.
3. **The measured package grants `InternalsVisibleTo` to its `.Benchmarks` project,** in its `AssemblyInfo.cs`. A
   benchmark project is a verification project that never ships, like a test project, so
   [project-template ADR-0104](project-template/0104-no-cross-assembly-internalsvisibleto.md) holds: production
   assemblies never see each other's internals.
4. **Every benchmark class has one shape.**
   - It is `public`, unsealed, because BenchmarkDotNet derives from it, and `[MemoryDiagnoser]`.
   - An input that a method takes by `in` or fills by `out` is a private field, because a ref target cannot be a
     property, which also exempts it from `NCJ0001`
     ([ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
     decision 2).
   - A result goes to a private `Result` auto-property, because a public method cannot return an `internal` type.
   - Inputs come from a `Random` with a fixed seed.
   - `Main` returns `1` when a benchmark fails, so `--job Dry` is a smoke check.
5. **An optimization quotes its measurement.** A pull request that optimizes a primitive quotes the before and after
   tables of `dotnet run -c Release --project benchmarks/NCode.Jose.EdDsa.Benchmarks -- --filter '*<Class>*'` from one
   machine. The numbers come from a developer's machine, never from CI.

## Options considered

- **Benchmarks in the `.Tests` project.** Rejected: they would run under the test host in a Debug build, which
  BenchmarkDotNet refuses.
- **Linking the primitive's sources into the benchmark project.** Rejected: it measures a second compilation that can
  drift from the shipped one.
- **Measuring only through `EdDsaSignatureAlgorithm`.** Rejected: it cannot isolate a field or group operation.
- **Running the benchmarks in CI.** Rejected: shared runners give noisy numbers that prove nothing, at minutes per run.
- **A benchmark project the build compiles and nothing runs (chosen).** It sees the internals, measures the shipped
  compilation, and stays current because the build compiles it.

## Consequences

- A primitive's signature change that breaks a benchmark fails the build, so the benchmarks stay current.
- A benchmark result is evidence one developer produces for one pull request, never a gate.
- A benchmark project never packs and grants no production assembly access to another's internals.

## References

- [NCodeGroup/identity ADR-1386](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1386-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)
  — the rule this record takes
- [project-template ADR-0104](project-template/0104-no-cross-assembly-internalsvisibleto.md) — no cross-assembly
  `InternalsVisibleTo`
- [project-template ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) — the
  hot-path exception a benchmark justifies
- [ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md):
  The product's code arrives as a copy of NCodeGroup/identity at a release tag, and its history stays there
  — the benchmark arrives with the code
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — `NCJ0001`
- [#13](https://github.com/NCodeGroup/Jose/issues/13) (this decision)
