# 1698. A package of major 1 or more, a release candidate included, fails its build over an NCodeGroup package below 1.0.0

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** NCode Group
- **Amends:** 1689

## Context

[ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)
decision 4 has a stable release depend only on stable NCodeGroup packages: NU5104 fails the pack of a stable package
with a labelled dependency, and review refuses a 0.y.z one. A 0.y.z version carries no prerelease label, so NU5104
passes it, as that record's experiment shows.

A release candidate, such as `1.0.0-rc.1`, carries every package at its version and tries what its major version ships
([ADR-1696](1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md)).
Semantic Versioning orders it below 1.0.0, and NU5104 refuses no dependency of a prerelease package. The change that
prepares the first candidate is the first whose build has a version of major 1.

`Directory.Packages.props` pins each NCodeGroup package a shipping package references at a version of major 1 or more,
and every package's build resolves NCodeGroup packages of major 1 or more alone, transitive ones included (read
2026-12-16). Each NCodeGroup package ID starts with `NCode.`.

Nerdbank.GitVersioning sets `PackageVersion` from `version.json` in its `GetBuildVersion` target, which runs before
`CoreCompile`. After `ResolveReferences`, where the other build guards run, `PackageVersion` still holds the SDK's
default, `1.0.0`, and a project reference to another package of the product carries the version its restore saw, not
the one it packs at (an experiment, 2026-12-16).

`Directory.Build.targets` holds the product's build guards: each is a target whose error cites its record, and
`build/Test-BuildGuards.ps1` proves each against fixture projects in the gate
([ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 6).

## Decision

**The build guard `RequireStableNCodeDependencies` in `Directory.Build.targets` fails the build, and so the pack, of a
package whose version has a major of 1 or more, a release candidate's included, when it resolves a package whose ID
starts with `NCode.` at a version below 1.0.0, with a message that names each such package and cites this record.**

1. **Which packages.** Every project that packs and whose `PackageVersion` doesn't start with `0.`: a release, such
   as `1.0.0`, and a release candidate, such as `1.0.0-rc.1`, alike. A version of major 0, each `0.y.z` release and
   each build between them, passes.
2. **What it refuses.** A reference resolved from a package, a transitive one included, whose ID starts with `NCode.`
   and whose version Semantic Versioning orders below 1.0.0: a `0.y.z` version, labelled or not, or a `1.0.0`
   prerelease, such as `1.0.0-beta.1`. A project reference is a package of the product at the product's own version
   (ADR-1689 decision 2), so the guard skips it.
3. **When it runs.** Before `CoreCompile`, in every build, once Nerdbank.GitVersioning has set `PackageVersion` and
   the references have resolved. `dotnet pack` builds first, so the guard fails the pack too; `./build/dod.ps1`
   packs with `--no-build` after a build the guard ran in.
4. **Proved by a check.** `build/Test-BuildGuards.ps1` refuses a `1.0.0` package and a `1.0.0-rc.1` package over an
   NCodeGroup package of major 0 and a `2.0.0` package over an NCodeGroup `1.0.0-beta.1`, and passes a `0.76.0`
   package and a build between two 0.y.z releases over an NCodeGroup package of major 0, a `1.0.0-rc.1` package over
   NCodeGroup packages of 1.0.0 or later, a `1.0.0` package over another publisher's package of major 0 and over a
   project reference, and a test project, as ADR-1559 decision 6 proves each guard.
5. **What it amends.** This guard takes the place of ADR-1689 decision 4's review of a 0.y.z dependency; that
   decision's pins and NU5104 stay as it says.

## Options considered

- **Review alone, as ADR-1689 decision 4 says.** Rejected: a dependency that arrives transitively, such as through a
  later NCode.Secrets.Abstractions, changes no line a reviewer reads.
- **A guard on releases alone, leaving out a version with a prerelease label.** Rejected: a candidate would ship a
  dependency graph its major version can't, and the first build to refuse it would be the major version's own, after
  consumers tried the candidate.
- **A guard that runs as the package is packed, before `GenerateNuspec`.** Rejected: `./build/dod.ps1` packs with
  `--no-build`, where no reference resolves, so the gate's pack would pass a package the guard refuses.
- **A guard that reads the versions `Directory.Packages.props` pins.** Rejected: it misses a transitive NCodeGroup
  package, which no pin names
  ([ADR-1558](1558-the-template-adr-1547-and-adr-1549-hold-identitys-versioning-and-warning-rules-and-no-transitive-package-is-pinned.md)).
- **A guard after `ResolveReferences`, where the other guards run.** Rejected: `PackageVersion` holds the SDK's
  default there, so the guard would read every 0.y.z build as major 1.
- **The guard before `CoreCompile`, on releases and release candidates (chosen).**

## Consequences

- A change that sets `version.json` to a candidate or a release of major 1 or more over an NCodeGroup package below
  1.0.0 fails its build, naming that package.
- A capability that needs an NCodeGroup package below 1.0.0 stays out of every build of major 1 or more, the
  candidates' included, until that package's first stable release.
- Smell: a packable project that sets `ImportDirectoryBuildTargets` to `false`; an NCodeGroup package whose ID doesn't
  start with `NCode.`; a pack run with `--no-build` without a build of the same version before it.

## References

- `Directory.Build.targets`, `build/Test-BuildGuards.ps1`
- [ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md):
  Every package ships stable at one shared version, and a draft specification's API is marked experimental
  — every package stable at one version, and only stable NCodeGroup dependencies (amended)
- [ADR-1696](1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md):
  A major version's release candidates are published by hand as prereleases, and each ships the public API
  — a major version's release candidates
- [ADR-1558](1558-the-template-adr-1547-and-adr-1549-hold-identitys-versioning-and-warning-rules-and-no-transitive-package-is-pinned.md):
  The template, ADR-1547 and ADR-1549 hold NCodeGroup/identity's versioning and warning rules, and no transitive package
  is pinned
  — no transitive package is pinned
- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — the build guards and how each is proved
- [NuGet Warning NU5104](https://learn.microsoft.com/nuget/reference/errors-and-warnings/nu5104) — a stable package
  with a prerelease dependency
- [#324](https://github.com/NCodeGroup/Jose/issues/324) (fail a stable pack over a 0.y.z NCodeGroup dependency)
