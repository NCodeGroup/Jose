# 1559. The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its OpenTelemetry guard

- **Status:** Accepted (amended by 1589, 1687)
- **Date:** 2026-12-05
- **Deciders:** NCode Group
- **Supersedes:** [project-template ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md), decision 1, for every shipping package

## Context

NCodeGroup/identity's [`Directory.Build.targets`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Build.targets)
runs four build guards beside the banned-API lists and the allowed-package check that
[ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
carries, and its
[`build/tests/build-guards.tests.ps1`](https://github.com/NCodeGroup/identity/blob/v0.7.4/build/tests/build-guards.tests.ps1)
proves each one (read 2026-12-05):

- `RejectLoggingGeneratorReplacement`
  ([NCodeGroup/identity ADR-1385](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1385-no-shipping-package-replaces-its-consumers-logging-generator-or-carries-microsoft-extensions-http-resilience.md))
  fails a project whose `IsPackable` is not `false` when it resolves an analyzer of
  `Microsoft.Extensions.Telemetry.Abstractions` or sets `DisableMicrosoftExtensionsLoggingSourceGenerator`. That
  package's `buildTransitive` targets switch the `[LoggerMessage]` generator off in every project that consumes it,
  directly or through another package, and add a generator that emits a different logged-state type, so a package that
  carries it changes the logging code of its consumers' own projects. `Microsoft.Extensions.Http.Resilience`, which
  [project-template ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md)
  decision 1 names for bounding outbound calls, brings it.
- `RejectOpenTelemetryOutsideItsPackage`
  ([NCodeGroup/identity ADR-1197](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1197-telemetry-has-one-owner-per-signal-bounded-attributes-and-spans-that-mirror-their-histograms.md)
  decision 8) fails a project whose `IsPackable` is not `false` when it resolves an `OpenTelemetry` package, except the
  one opt-in package that composes a host's telemetry pipeline.
- `RequireRuntimeBand`
  ([NCodeGroup/identity ADR-1519](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1519-every-microsoft-extensions-aspnet-core-and-ef-core-package-is-on-the-target-frameworks-release-band.md))
  fails a .NET project that resolves a package of the .NET release at a major other than its target framework's: the
  ids starting `Microsoft.Extensions.`, `Microsoft.AspNetCore.` and `Microsoft.EntityFrameworkCore`, and
  `Npgsql.EntityFrameworkCore.PostgreSQL`, `System.Formats.Cbor`, `System.Security.Cryptography.Xml` and
  `System.Text.Json`. Such a package above the host's shared framework ships app-local, so the host runs one release's
  assemblies beside another's, a combination neither release tests.
- `RequirePackingFollowsFolder`
  ([NCodeGroup/identity ADR-1501](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1501-a-projects-top-level-folder-and-name-say-whether-it-ships-and-what-it-is.md)
  decision 6) fails a project under `src/` that does not pack, holds no code of its own or has no `README.md`, and a
  project outside `src/` that packs.

The product's code at NCodeGroup/identity `v0.7.4` and the restore output of each of its projects (read 2026-12-05):

- Its nineteen packages are libraries under `src/`, each with its own `README.md`; its fifteen test projects are under
  `tests/`, and its benchmark is under `benchmarks/`. No project sets `IsPackable` in its own project file: each folder
  outside `src/` turns packing off in its `Directory.Build.props`, as
  [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) decision 1 says for
  `benchmarks/`. The benchmark's name does not end `.Tests`, the one name `build/ProjectTemplate.props` turns packing
  off for.
- Every package, every test project and the benchmark target one framework, the LTS the product targets. Every package
  resolves its `Microsoft.Extensions` packages and `System.Formats.Cbor` on that LTS's band, those its dependencies
  bring included, such as `Microsoft.Extensions.Hosting.Abstractions` through `Azure.Core`, and none resolves an
  ASP.NET Core or EF Core package.
- No package resolves `Microsoft.Extensions.Telemetry.Abstractions`, `Microsoft.Extensions.Http.Resilience`, a `Polly`
  package or an `OpenTelemetry` package. The product's code declares no `[LoggerMessage]` method, creates no meter or
  activity source, and uses no `HttpClient`: its remote key providers call their services through
  `AWSSDK.KeyManagementService`, `Azure.Security.KeyVault.Keys` and `Google.Cloud.Kms.V1`.

In this repository, [`publish.yml`](../../.github/workflows/publish.yml) packs every packable project and pushes each
package to nuget.org
([ADR-1550](1550-every-package-of-the-product-is-published-by-publish-yml-through-nuget-org-trusted-publishing.md)),
and `build/ProjectTemplate.props` packs the repository's `README.md` into a package that has none of its own, which
`.template/Test-Readme.ps1` fails in CI. ADR-1549 decision 6's check reads a shipping project's declared
`PackageReference` items, so a package that arrives through an allowed package's own dependencies passes it, and
[ADR-1558](1558-the-template-adr-1547-and-adr-1549-hold-identitys-versioning-and-warning-rules-and-no-transitive-package-is-pinned.md)
decision 5 pins no transitive package. NCodeGroup/Registration, whose `NCode.Registration` package the product
references
([ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)),
pins its `Microsoft.Extensions` packages on its target framework's band in its
[`Directory.Packages.props`](https://github.com/NCodeGroup/Registration/blob/6e957dddd0ad146fbc71738f6e39a06fb77ef911/Directory.Packages.props)
and has Dependabot ignore their major updates in its
[`.github/dependabot.yml`](https://github.com/NCodeGroup/Registration/blob/6e957dddd0ad146fbc71738f6e39a06fb77ef911/.github/dependabot.yml),
with no build check (read 2026-12-05).

## Decision

**The product carries `RejectLoggingGeneratorReplacement`, `RequireRuntimeBand` and `RequirePackingFollowsFolder` as
checks of this repository's own, in `Directory.Build.targets` with their messages citing this record, and drops
`RejectOpenTelemetryOutsideItsPackage`.**

1. **Logging generator: carried.** `RejectLoggingGeneratorReplacement` fails every project whose `IsPackable` is not
   `false` when it resolves an analyzer of `Microsoft.Extensions.Telemetry.Abstractions` or sets
   `DisableMicrosoftExtensionsLoggingSourceGenerator`, as NCodeGroup/identity ADR-1385 decision 3 says. The product's
   packages are libraries, their consumers declare `[LoggerMessage]` methods of their own, and the package reaches
   those consumers through a dependency of a dependency as surely as through a reference, which only this check reads.
   A test project may resolve it, since none ships. `Microsoft.Extensions.Http.Resilience` brings that package, so
   this record supersedes project-template ADR-0145 decision 1's choice of it for every shipping package: a shipping
   package that makes an outbound HTTP call bounds it with the per-attempt and total timeouts and the bounded,
   exponential, jittered retries that decision sets, through a pipeline that brings neither package, and the change
   that adds the call names that pipeline in a record of its own. The product's code makes no outbound HTTP call.
2. **Runtime band: carried.** `RequireRuntimeBand` fails every project whose target framework is .NET
   (`.NETCoreApp`), tests and the benchmark included, that resolves a package of the .NET release at a major other than
   its target framework's: the ids starting `Microsoft.Extensions.`, `Microsoft.AspNetCore.` and
   `Microsoft.EntityFrameworkCore`, and `System.Formats.Cbor`, `System.Security.Cryptography.Xml` and
   `System.Text.Json`. It admits no exception. `Npgsql.EntityFrameworkCore.PostgreSQL` leaves the list: it is
   NCodeGroup/identity's database provider, not a package of the .NET release, and the product has no database.
3. **Band pins and Dependabot.** `Directory.Packages.props` pins each band package the product references at one patch
   of the band, the newest past the cooldown
   ([project-template ADR-0009](project-template/0009-new-dependency-versions-wait-a-cooldown.md)). A dependency
   release that lifts a band package onto another major is not taken: the dependency stays at its newest release on
   the band, held there by an `ignore` rule in `.github/dependabot.yml` whose comment names the issue that tracks its
   release on the band, never by a pin of the lifted package (ADR-1558 decision 5). From the change that adds the first
   band pin, the `nuget` entry of `.github/dependabot.yml` ignores semver-major updates of the band packages, as
   NCodeGroup/Registration's does for `Microsoft.Extensions.*`: the band moves with the target framework, as one
   planned migration.
4. **Packing follows the folder: carried.** `src/` holds only the published packages, each with its own `README.md`.
   `tests/`, `benchmarks/` and `analyzers/` each turn packing off in a `Directory.Build.props` of their own that
   imports the root's, and no project sets `IsPackable` itself. `RequirePackingFollowsFolder` fails, in every build, a
   project under `src/` that does not pack, holds no code of its own (a `Compile` item outside its intermediate output
   folder) or has no `README.md` beside its project file, and a project outside `src/` that packs, as
   NCodeGroup/identity ADR-1501 decision 6 says. NCodeGroup/identity ADR-1501's other decisions, on hosts, a frontend
   workspace, its tools and its project names, have no subject in the product.
5. **OpenTelemetry: dropped.** The product records no metric or trace and has no package that composes a host's
   telemetry pipeline, the one package the guard exempts, and ADR-1549 decision 6 refuses an `OpenTelemetry` package
   that a shipping project references. An `OpenTelemetry` package that a cloud SDK brings is that SDK's dependency,
   which a consumer of the provider package takes with the SDK, and unlike `Microsoft.Extensions.Telemetry.Abstractions`
   it changes no consumer's build. A package of the product that records a metric or a trace does so through the
   runtime's `System.Diagnostics.Metrics` and `ActivitySource`, as
   [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) and
   [ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) say, in a change with a record of its
   own.
6. **Proved by a check.** Each carried target is tested as NCodeGroup/identity's `build/tests/build-guards.tests.ps1`
   tests it: one project the target passes, and one it refuses with this record's number in its message.

## Options considered

- **The four guards as NCodeGroup/identity has them.** Rejected: the OpenTelemetry guard exempts a package the product
  does not have and refuses what ADR-1549 decision 6 refuses, and the band list names a database provider the product
  does not use.
- **None of the four, with ADR-1549 decision 6's check alone.** Rejected: that check reads declared references, so a
  dependency that brings `Microsoft.Extensions.Telemetry.Abstractions` or lifts a band package passes it, and it reads
  neither a project's folder nor whether it packs.
- **Dependabot rules and review alone.** Rejected: a dependency's minor release can lift a band package, which no
  major-update `ignore` rule holds back, and a reviewer reads the declared references, not the resolved ones.
- **An OpenTelemetry guard with no exemption.** Rejected: it adds a target for a package that no project of the product
  references and that ADR-1549 decision 6 refuses as a reference.
- **Three guards carried and the OpenTelemetry guard dropped (chosen).**

## Consequences

- A consumer of the product's packages keeps its own `[LoggerMessage]` generator, and the product's packages bring a
  host no Microsoft.Extensions assembly of another band.
- A dependency release that brings the logging-generator package or lifts a band package fails the build of the
  projects that take it, and is not taken.
- Moving to the next band changes the target framework, the pins and the Dependabot rule together.
- A project in the wrong folder, a package without its own readme and a project outside `src/` that packs fail the
  build with a message that cites this record, before `publish.yml` packs anything.
- Smell: `IsPackable` set in a project file, `DisableMicrosoftExtensionsLoggingSourceGenerator` set anywhere, a
  Dependabot `ignore` rule that holds a dependency without naming the issue it waits on, or an `OpenTelemetry` package
  among a package's dependencies.

## References

- [NCodeGroup/identity ADR-1197](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1197-telemetry-has-one-owner-per-signal-bounded-attributes-and-spans-that-mirror-their-histograms.md)
  — the OpenTelemetry guard
- [NCodeGroup/identity ADR-1385](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1385-no-shipping-package-replaces-its-consumers-logging-generator-or-carries-microsoft-extensions-http-resilience.md)
  — the logging-generator guard
- [NCodeGroup/identity ADR-1501](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1501-a-projects-top-level-folder-and-name-say-whether-it-ships-and-what-it-is.md)
  — the packing-folder guard
- [NCodeGroup/identity ADR-1519](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1519-every-microsoft-extensions-aspnet-core-and-ef-core-package-is-on-the-target-frameworks-release-band.md)
  — the runtime-band guard
- identity's [`Directory.Build.targets`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Build.targets)
  and [`build/tests/build-guards.tests.ps1`](https://github.com/NCodeGroup/identity/blob/v0.7.4/build/tests/build-guards.tests.ps1)
- NCodeGroup/Registration's
  [`Directory.Packages.props`](https://github.com/NCodeGroup/Registration/blob/6e957dddd0ad146fbc71738f6e39a06fb77ef911/Directory.Packages.props)
  and [`.github/dependabot.yml`](https://github.com/NCodeGroup/Registration/blob/6e957dddd0ad146fbc71738f6e39a06fb77ef911/.github/dependabot.yml)
  — its band pins
- [project-template ADR-0009](project-template/0009-new-dependency-versions-wait-a-cooldown.md) — the cooldown
- [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) and
  [ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) — metrics and traces
- [project-template ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md)
  — bounded outbound calls
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the allowed-package check
- [ADR-1550](1550-every-package-of-the-product-is-published-by-publish-yml-through-nuget-org-trusted-publishing.md):
  Every package of the product is published by publish.yml through nuget.org trusted publishing
  — what `publish.yml` publishes
- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — the registration package
- [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) — the benchmark's
  folder
- [ADR-1558](1558-the-template-adr-1547-and-adr-1549-hold-identitys-versioning-and-warning-rules-and-no-transitive-package-is-pinned.md):
  The template, ADR-1547 and ADR-1549 hold NCodeGroup/identity's versioning and warning rules, and no transitive package
  is pinned
  — no transitive pinning
- [#12](https://github.com/NCodeGroup/Jose/issues/12) (this decision)
