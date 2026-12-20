# 1547. NCode.Jose's versions start at 0.1.0, above every version nuget.org lists for its packages

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

[NCodeGroup/identity ADR-1545](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1545-the-ncode-jose-packages-carry-the-familys-version-until-they-move-to-their-own-repository.md)
decision 3 gives the product's repository a `version.json` of its own. Its first release raises the minor version of the
newest version nuget.org lists for any of the product's packages, and the line stays at major 0 until the product's own
stable release. Decision 2 lets NCodeGroup/identity's releases publish the product's packages while its code is there.

A nuget.org version is permanent, and a package's versions rise.

nuget.org lists none of the nineteen IDs the product's packages carry (read 2026-12-05). The sixteen IDs the packages
had in NCodeGroup/identity, `NCode.Identity.Jose`, `NCode.Identity.Jose.Abstractions`, `NCode.Identity.Jose.EdDsa`,
`NCode.Identity.Jose.SdJwt`, `NCode.Identity.Jose.Secp256k1`, `NCode.Identity.Jwk`, `NCode.Identity.Jwt`,
`NCode.Identity.Jwt.Abstractions`, `NCode.Identity.Cose`, `NCode.Identity.Cose.Abstractions`, `NCode.Identity.Cwt`,
`NCode.Identity.Cwt.Abstractions`, `NCode.Identity.Secrets`, `NCode.Identity.Secrets.Abstractions`,
`NCode.Identity.Json` and `NCode.Identity.Time`, each list only 0.0.1-alpha (read 2026-12-05).

## Decision

**The product's version line starts at 0.1.0, every package carries the one version of the root `version.json`, and the
line stays at major 0 until the product's own stable release.**

1. **0.1.0.** The minor above 0.0.1, the newest version listed; [`version.json`](../../version.json) holds
   `"version": "0.1.0"` and its release tag is `v0.1.0`.
2. **One version.** Every package takes the root `version.json`'s version through Nerdbank.GitVersioning
   ([project-template ADR-0138](project-template/0138-package-versions-come-from-version-json-through-nerdbank-gitversioning.md));
   a release's version carries no prerelease label
   ([project-template ADR-0075](project-template/0075-a-releases-version-carries-no-prerelease-label.md)).
3. **Read again before the release.** The plan whose `Release:` line publishes the product's packages for the first time
   reads nuget.org for the nineteen IDs and the sixteen `NCode.Identity.*` IDs again; when any lists 0.1.0 or later,
   `version.json` and the `Release:` line take the minor above the newest one listed.
4. **Pre-release.** `AGENTS.md`'s Landing section says `pre-release: untracked`, so the changelog describes the product
   as it is and no compatibility rule binds before 1.0.0
   ([project-template ADR-0015](project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md)).

## Options considered

- **The family's version, continuing NCodeGroup/identity's line.** Rejected: NCodeGroup/identity ADR-1545 decision 3
  starts a line of the product's own, and that version counts NCode.Identity's releases.
- **0.0.2, a patch raise.** Rejected: the rule raises the minor, and 0.0.x reads as a placeholder.
- **1.0.0.** Rejected: the rule keeps major 0 until the product's own stable release, and the API is not yet reviewed in
  this repository.
- **0.1.0 (chosen).**

## Consequences

- Every package of a release carries one version, and that version is above every version nuget.org lists for the
  product's packages.
- The release that publishes the packages for the first time checks nuget.org again, so a version a maintainer published
  meanwhile never collides.
- Smell: a release below a version nuget.org lists, or two packages at different versions.

## References

- [NCodeGroup/identity ADR-1545](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1545-the-ncode-jose-packages-carry-the-familys-version-until-they-move-to-their-own-repository.md)
  — the product's own version line
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product and its package names
- [project-template ADR-0015](project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md) — the
  pre-release changelog
- [project-template ADR-0075](project-template/0075-a-releases-version-carries-no-prerelease-label.md) — no prerelease
  label
- [project-template ADR-0138](project-template/0138-package-versions-come-from-version-json-through-nerdbank-gitversioning.md)
  — the version source
- [`version.json`](../../version.json) — the version
- [#4](https://github.com/NCodeGroup/Jose/issues/4) (this decision)
