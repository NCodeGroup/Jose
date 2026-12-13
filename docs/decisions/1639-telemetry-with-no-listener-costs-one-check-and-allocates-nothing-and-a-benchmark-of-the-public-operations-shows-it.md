# 1639. Telemetry with no listener costs one check and allocates nothing, and a benchmark of the public operations shows it

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

Microsoft Learn, Creating Metrics (read 2026-12-13), says recording typically runs in under 10 ns when no tool collects
data, and that `Add` and `Record` allocate nothing with three or fewer tags passed one by one, while `TagList` avoids
allocation for more. Microsoft Learn, Distributed tracing instrumentation (read 2026-12-13), says `StartActivity`
returns null without an interested listener, and that `Activity.IsAllDataRequested` says whether a listener reads tags.
An instrument's `Enabled` is true while a listener is subscribed to it, and `ActivitySource.HasListeners()` is true
while a listener listens to the source.

A tag value is an `object?`, so a value type passed as one is boxed, an allocation made before the instrument checks
for a listener.

[ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) measures a package's
primitive in `benchmarks/<Package>.Benchmarks/`, a BenchmarkDotNet project of `[MemoryDiagnoser]` classes that the build
compiles and nothing runs. The measured package grants `InternalsVisibleTo` to it, and an optimization quotes before and
after tables of `dotnet run -c Release --project <the project> -- --filter '*<Class>*'` from one machine; `--job Dry` is
a smoke check. `benchmarks/NCode.Jose.EdDsa.Benchmarks` is the one benchmark project.

The tests of one test project run in parallel in one process, and a static activity source is shared by every test
there ([project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md)), so one test's
`ActivityListener` turns the source on for all of them.

## Decision

**An operation with no listener checks once whether anything listens and then runs as it would without instrumentation,
allocating nothing for it; a benchmark of the public operations, quoted from before and after the instrumentation, shows
it.**

1. **One check.** On entry an operation asks its metrics class whether its histogram's `Enabled` or its source's
   `HasListeners()` is true. When neither is, it takes no timestamp, builds no `TagList`, starts no `Activity` and runs
   the operation's own code, with no extra async state machine, closure or delegate around it.
2. **Nothing allocated.** Tag values are strings the code already holds, constants and registered algorithm codes, never
   a boxed value or a string built for a tag; an instrument gets at most three tags one by one, or a `TagList`.
3. **Timing.** `Stopwatch.GetTimestamp()` at the start and `Stopwatch.GetElapsedTime` at the end, only when something
   listens; never a `Stopwatch` instance or `DateTime.UtcNow`.
4. **Span data.** Attributes are set only when `Activity.IsAllDataRequested` is true.
5. **The benchmark.** #135 creates `benchmarks/NCode.Jose.Benchmarks` (ADR-1556 decision 1) with the class
   `TelemetryBenchmarks`, `[MemoryDiagnoser]`, which runs, with no listener and through the public API, an `HS256` JWS
   signing and its verification and a `dir` and `A256GCM` JWE encryption and its decryption; #136 adds a JWT validation
   to it. A further benchmark records one operation through `JoseMetrics` with no listener, reached through
   `InternalsVisibleTo` (ADR-1556 decision 3), and its `Allocated` column shows no bytes.
6. **The proof.** The story commits the benchmark before the instrumentation, runs it at that commit and at its last,
   and its pull request quotes both tables (ADR-1556 decision 5): each operation's `Allocated` is the same in both. No
   CI job runs it.

## Options considered

- **(a) A unit test of allocated bytes.** Rejected: another test's `ActivityListener` in the same process turns the
  source on for every test.
- **(b) A benchmark of the recording path alone.** Rejected: it can't show an async state machine or a closure the
  instrumentation adds around an operation.
- **(c) Benchmarks run in CI.** Rejected: ADR-1556 rejects it, since shared runners give noisy numbers.
- **(d) Instrumentation behind an option the host turns on.** Rejected: a listener is that switch already, and an
  option is one more setting to get wrong.
- **(e) One check, no allocation, and before and after tables.** Chosen.

## Consequences

- A host that collects nothing pays one check per operation; a change that adds an allocation shows in the next table.
- Smell: a tag value of a value type, a string interpolated for a tag, an async wrapper every call runs through, or a
  recording outside the check.

## References

- [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) — the benchmark
  project, its access to internals and the before and after tables
- [project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) — one static activity
  source, shared by every test of a project
- Microsoft Learn, Creating Metrics (read 2026-12-13)
- Microsoft Learn, Distributed tracing instrumentation (read 2026-12-13)
- [#134](https://github.com/NCodeGroup/Jose/issues/134) (this decision)
