# 1687. A project outside src/ sets IsPackable to false in its own project file, the file the template's scripts read

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** NCode Group
- **Amends:** 1559

## Context

`tests/`, `benchmarks/` and `analyzers/` each set `IsPackable` to `false` in a `Directory.Build.props` of their own,
and `RequirePackingFollowsFolder` in `Directory.Build.targets` refuses a project there that packs
([ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 4). MSBuild evaluates `IsPackable` to `false` for a project there that takes it from its folder alone, so a
check of the evaluated value alone passes it. The project template's scripts don't evaluate MSBuild: each reads a
project file's own text, and counts the project as a package unless its name ends in `.Tests` or that text sets
`IsPackable` to `false`.

- [build/Update-Baseline.ps1](../../build/Update-Baseline.ps1), which
  [raise-baseline.yml](../../.github/workflows/raise-baseline.yml) runs as the baseline job of
  [publish.yml](../../.github/workflows/publish.yml) once a stable release is published, waits for nuget.org to list
  each such package at that release's version, and fails after 30 minutes when one is never listed.
- [.template/Test-Readme.ps1](../../.template/Test-Readme.ps1), which CI and the Definition of Done run, asks each such
  package for a readme that opens with the template's package header, whose badges link to the package's nuget.org
  page.

A project outside `src/` that takes `IsPackable` from its folder's `Directory.Build.props` alone is one both scripts
count as a package: the baseline job waits for a package nuget.org never lists, and fails, as
[NCodeGroup/Secrets#112](https://github.com/NCodeGroup/Secrets/issues/112) found for that repository's analyzers, and
`.template/Test-Readme.ps1` asks the project's readme for a package header whose badges link to a nuget.org page that
doesn't exist. The scripts are the template's, and template updates replace them.

## Decision

**A project outside `src/` whose name doesn't end in `.Tests` sets `<IsPackable>false</IsPackable>` in its own project
file, beside its folder's `Directory.Build.props`, and `RequirePackingFollowsFolder` refuses one that doesn't.**

1. **The declaration.** `analyzers/NCode.Jose.Analyzers`, `benchmarks/NCode.Jose.Benchmarks`,
   `benchmarks/NCode.Jose.EdDsa.Benchmarks` and `tests/NCode.Jose.AotSmoke` set it, each with a comment that says why,
   and their readmes carry no package header. A project whose name ends in `.Tests` needs none: every script skips it
   by its name.
2. **The guard.** `RequirePackingFollowsFolder` reads the project file's text and fails a project outside `src/`,
   other than a `.Tests` one, whose text doesn't hold `<IsPackable>false</IsPackable>`. `build/Test-BuildGuards.ps1`
   proves it with a fixture that takes `IsPackable` false from a property, which it refuses, and a `.Tests` fixture
   that does the same, which it passes.

This amends ADR-1559 decision 4, under which no project sets `IsPackable` itself and the guard reads only the evaluated
`IsPackable`. The rule and its guard are those of
[NCodeGroup/Secrets ADR-1657](https://github.com/NCodeGroup/Secrets/blob/v1.5.0/docs/decisions/1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md),
carried here beside the other guards the two repositories share.

## Options considered

- **Have the scripts read `IsPackable` as MSBuild evaluates it.** Rejected here: the scripts are the template's, and a
  change to them reaches this repository only through a template update;
  [NCodeGroup/project-template#1348](https://github.com/NCodeGroup/project-template/issues/1348) asks the template
  for it.
- **Set it in `analyzers/NCode.Jose.Analyzers` alone, with no guard.** Rejected: the benchmarks and the AOT smoke
  application fail the same way, and the next project outside `src/` would too, with nothing to say so before a
  publication's baseline job fails.
- **Set it in each project file and refuse a project without it (chosen).**

## Consequences

- A project outside `src/` repeats the `IsPackable` its folder sets, with a comment that says why.
- The baseline job waits only for the packages `publish.yml` publishes, and `.template/Test-Readme.ps1` asks only them
  for a package header.
- A record that amends this one can drop the declarations and the guard once the template's scripts read `IsPackable`
  as MSBuild evaluates it.
- Smell: a baseline job that waits for a project nuget.org never lists, or a package header in the readme of a project
  that isn't packed.

## References

- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — the packing-folder guard
- [NCodeGroup/Secrets ADR-1657](https://github.com/NCodeGroup/Secrets/blob/v1.5.0/docs/decisions/1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md)
  — the rule and guard this record carries
- [Directory.Build.targets](../../Directory.Build.targets) and
  [build/Test-BuildGuards.ps1](../../build/Test-BuildGuards.ps1)
- [build/Update-Baseline.ps1](../../build/Update-Baseline.ps1) and
  [.template/Test-Readme.ps1](../../.template/Test-Readme.ps1)
- [NCodeGroup/project-template#1348](https://github.com/NCodeGroup/project-template/issues/1348)
- [#249](https://github.com/NCodeGroup/Jose/issues/249) (this decision)
