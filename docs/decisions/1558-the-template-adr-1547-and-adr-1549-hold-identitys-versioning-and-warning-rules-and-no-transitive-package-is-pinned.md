# 1558. The template, ADR-1547 and ADR-1549 hold NCodeGroup/identity's versioning and warning rules, and no transitive package is pinned

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

[NCodeGroup/identity ADR-1003](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1003-the-family-versions-in-lockstep-from-one-version-json-and-ships-source-linked-symbol-packages.md)
versions every package in lockstep from one `version.json` through Nerdbank.GitVersioning, keeps package versions in
`Directory.Packages.props` with `CentralPackageTransitivePinningEnabled` on, and ships deterministic builds with Source
Link and symbol packages.
[NCodeGroup/identity ADR-1127](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1127-every-project-builds-with-zero-warnings-and-the-familys-own-banned-apis-bind-shipping-code.md)
holds every project, tests included, to zero warnings, turns five analyzer rules off for tests, raises `IDE0005`, keeps
the public API analyzer to packable projects and binds code with its banned-API lists.

This repository's build carries the project template's rules in `build/ProjectTemplate.props`,
`build/ProjectTemplate.globalconfig`, `build/ProjectTemplate.Tests.globalconfig`, `Directory.Packages.props` and
`version.json`, and its own records cover the product's version line and banned-API lists (read 2026-12-05). With
`CentralPackageTransitivePinningEnabled` on, `dotnet pack` writes each pinned transitive package into the package's
dependencies, which makes it a dependency of every consumer
([Central Package Management](https://learn.microsoft.com/nuget/consume-packages/central-package-management), read
2026-12-05), and the allowed-package check of
[ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
decision 6 reads `PackageReference` items, not pinned versions.

## Decision

**The product takes NCodeGroup/identity ADR-1003 and ADR-1127 through the records below, which hold each of their rules,
and has no record that repeats them; central pinning of transitive packages stays off.**

1. **Versioning (ADR-1003).** One version for every package from the root `version.json` through Nerdbank.GitVersioning:
   [ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)
   decision 2 and
   [project-template ADR-0138](project-template/0138-package-versions-come-from-version-json-through-nerdbank-gitversioning.md),
   which also sets `cloudBuild.setVersionVariables` to `false` and has each plan with a `Release:` line set
   `version.json`. `assemblyVersion` precision `major`:
   [project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md).
   Package versions in `Directory.Packages.props`:
   [project-template ADR-0101](project-template/0101-central-package-management.md).
2. **Provenance (ADR-1003).** Source Link with `PublishRepositoryUrl`, `EmbedUntrackedSources` without
   `EmbedAllSources`, `IncludeSymbols` with `snupkg`, and `ContinuousIntegrationBuild` under CI:
   [project-template ADR-0130](project-template/0130-source-link-and-symbol-packages.md).
3. **Zero warnings (ADR-1127 decisions 1 to 5 and 8).** Every project, tests included, at zero warnings, `CA1707`,
   `CA1816`, `CA1859`, `CA1861`, `CA1869` and `CS1591` off for test projects, and `IDE0005` a warning with
   documentation generated: [project-template ADR-0100](project-template/0100-warnings-are-errors-in-every-project.md).
   Unused usings removed with `dotnet format style --diagnostics IDE0005`: `build/ProjectTemplate.globalconfig` and
   [`.github/instructions/csharp.instructions.md`](../../.github/instructions/csharp.instructions.md). CSharpier runs
   after it, because the two can disagree on the layout and the gate's `Format` stage checks CSharpier's:
   [project-template ADR-0148](project-template/0148-csharp-is-formatted-in-the-gate-and-files-carry-the-spdx-header.md).
   The public API analyzer only where `IsPackable` is not `false`:
   [project-template ADR-0131](project-template/0131-public-api-is-tracked-and-evolves-compatibly.md). The
   null-forgiving operator banned outside tests:
   [project-template ADR-0118](project-template/0118-the-null-forgiving-operator-is-banned-outside-tests.md).
4. **Banned APIs (ADR-1127 decisions 6 and 7).** The lists and their scopes: ADR-1549 decisions 4 and 5.
5. **No transitive pinning.** `CentralPackageTransitivePinningEnabled` stays at project-template ADR-0101's default,
   off, so no package of the product gains a dependency the allowed-package check never read. A vulnerable transitive
   dependency is forced to a patched version as ADR-0101 says, in a change that names the advisory and checks each
   pinned package against ADR-1549 decision 6's list.

## Options considered

- **A record of the product's own for each of ADR-1003 and ADR-1127.** Rejected: it would state rules that the template
  and ADR-1547 and ADR-1549 already hold, and two texts of one rule drift.
- **Transitive pinning on, as NCodeGroup/identity has it.** Rejected: each pinned package becomes a dependency of the
  product's packages, outside the allowed-package check.
- **Coverage named here, pinning off (chosen).**

## Consequences

- A reader who follows an NCodeGroup/identity citation of ADR-1003 or ADR-1127 finds the rule here in the record this
  one names.
- A change to one of these rules is a change to the record that holds it.
- Smell: `CentralPackageTransitivePinningEnabled` set without a named advisory, or a package of the product whose
  dependencies list a package outside ADR-1549 decision 6's list.

## References

- [NCodeGroup/identity ADR-1003](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1003-the-family-versions-in-lockstep-from-one-version-json-and-ships-source-linked-symbol-packages.md)
  and
  [NCodeGroup/identity ADR-1127](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1127-every-project-builds-with-zero-warnings-and-the-familys-own-banned-apis-bind-shipping-code.md)
  — the rules this record places
- [ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md) — the
  version line
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the banned-API lists and the allowed-package check
- [Central Package Management](https://learn.microsoft.com/nuget/consume-packages/central-package-management) —
  transitive pinning and `dotnet pack`
- [#13](https://github.com/NCodeGroup/Jose/issues/13) (this decision)
