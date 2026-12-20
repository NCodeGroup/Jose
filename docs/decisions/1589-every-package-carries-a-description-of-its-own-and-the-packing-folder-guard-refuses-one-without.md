# 1589. Every package carries a description of its own, and the packing-folder guard refuses one without

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** NCode Group
- **Amends:** 1559

## Context

nuget.org shows a package's description on its page and in search results, beside the readme the package carries. The
.NET SDK packs the `PackageDescription` property, which its pack targets set from `Description`, or to the placeholder
`Package Description` when a project sets no `Description` (`NuGet.Build.Tasks.Pack.targets` of the SDK `global.json`
pins, read 2026-12-06).
[Project-template ADR-0158](project-template/0158-package-metadata-drift-names-only-lost-metadata.md) names that
placeholder as metadata no project means to publish, and its check reads the published package on nuget.org, during a
template update, after a release has published it.

[ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 4's `RequirePackingFollowsFolder` fails, in every build, a project under `src/` that does not pack, holds no
code of its own or has no `README.md` beside its project file. Nothing else in the build reads a package's metadata.

## Decision

**Every project under `src/` sets a `Description` of its own in its project file, and `RequirePackingFollowsFolder`
fails, in every build, a project under `src/` whose package description is empty, blank or the SDK's placeholder,
`Package Description`, with a message that cites this record.**

1. **One description per package.** A package's `<Description>` is the last element of its project file's first
   `PropertyGroup` and says what the package is and holds, as its own `README.md` describes it. A package that
   implements a specification names it with its RFC numbers and "for NCode.Jose", and an abstractions package's
   description starts with "Contracts of".
2. **What the guard reads.** The guard reads `PackageDescription`, or `Description` when `PackageDescription` is empty,
   trimmed, so it refuses the placeholder the SDK packs and an empty value in a project that imports no SDK.
3. **Proved by a check.** `build/Test-BuildGuards.ps1` gives each of the guard's `src/` fixture projects a description,
   and refuses one with none and one whose description is the placeholder, as ADR-1559 decision 6 proves each guard.

This amends ADR-1559 decision 4, whose guard checks a package's folder, readme and code.

## Options considered

- **Descriptions alone, with no check.** Rejected: nothing then fails the build of a package that packs the
  placeholder, which reaches nuget.org with the next release.
- **Project-template ADR-0158's drift check alone.** Rejected: it reads nuget.org, runs only during a template update,
  and finds the placeholder only after a release has published it.
- **One shared description in `Directory.Build.props`.** Rejected: every package would show the same text, which tells
  a reader nothing of what the package holds.
- **A description of its own in each project file, checked by the packing-folder guard (chosen).**

## Consequences

- A package under `src/` fails the build until it sets a description of its own, as it does until it has a readme of
  its own, before `publish.yml` packs anything.
- Smell: a `Description` or `PackageDescription` set in `Directory.Build.props`, or one description copied word for word
  into another package.

## References

- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — the packing-folder guard
- [Project-template ADR-0158](project-template/0158-package-metadata-drift-names-only-lost-metadata.md) — the
  placeholder is lost metadata
- `Directory.Build.targets`, `build/Test-BuildGuards.ps1`
- [#45](https://github.com/NCodeGroup/Jose/issues/45) (this decision)
