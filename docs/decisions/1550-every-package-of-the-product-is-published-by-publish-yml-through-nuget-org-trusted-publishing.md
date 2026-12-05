# 1550. Every package of the product is published by publish.yml through nuget.org trusted publishing

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

`AGENTS.md`'s Landing section says `release: tag+release`, so
[`.github/workflows/tag-release.yml`](../../.github/workflows/tag-release.yml) tags and publishes a release when a pull
request merges, and starts [`.github/workflows/publish.yml`](../../.github/workflows/publish.yml)
([project-template ADR-0137](project-template/0137-the-release-workflow-starts-package-publishing.md)).

`publish.yml`'s header comment describes four jobs, so the job that builds the code never holds a publishing credential:
`pack` tests and packs every packable project in Release, `publish` runs in the `nuget` environment and pushes the
packages, `provenance` attests them and attaches them to the release, and `baseline` raises the package validation
baseline for a stable version only. The one-time setup is a trusted publishing policy on nuget.org for this repository
and the workflow file `publish.yml`, the `nuget` environment, whose deployment rule takes only the tag pattern `v*` and
which has no required reviewers, and the repository variable `NUGET_USER`, which names the nuget.org account that owns
the policy.

nuget.org trusted publishing exchanges the job's OIDC token for an API key valid for one hour, and a policy applies to
every package its owner owns ([Microsoft Learn](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing),
read 2026-12-05).

Every package of the product but `NCode.Jose.Json`, `NCode.Jose.Time` and `NCode.Jwk` depends on the registration
builder, seven of them directly, at NCodeGroup/identity's `v0.7.4` tag (read 2026-12-05), and
[NCodeGroup/identity ADR-1541](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1541-the-registration-builder-is-ncode-registration-a-standalone-package-in-a-repository-of-its-own.md)
makes it `NCode.Registration`, a standalone package in a repository of its own.

## Decision

**The template's publish.yml publishes all nineteen packages of the product to nuget.org on every release, through a
trusted publishing policy and the nuget environment, and nothing else publishes them.**

1. **Every package, every release.** Every packable project, each of the nineteen packages, is published at the
   release's one version ([ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md));
   no other workflow or person pushes them.
2. **Trusted publishing.** A nuget.org policy for repository `NCodeGroup/Jose` and workflow file `publish.yml`, owned by
   the nuget.org account that owns the `NCode` packages and named by the repository variable `NUGET_USER`, lets the
   workflow push; no API key is stored
   ([project-template ADR-0135](project-template/0135-packages-are-published-from-a-github-release-through-trusted-publishing.md)).
3. **The `nuget` environment.** It takes only tags matching `v*` and has no required reviewers: a person merges every
   pull request, and that merge is the approval.
4. **Provenance.** [`release-provenance.yml`](../../.github/workflows/release-provenance.yml) attests the packages and
   attaches them, the provenance and an SBOM to the release
   ([project-template ADR-0139](project-template/0139-releases-carry-build-provenance.md)).
5. **No baseline while pre-release.** The project sets no `PackageValidationBaselineVersion` until 1.0.0, and
   [`raise-baseline.yml`](../../.github/workflows/raise-baseline.yml) runs for stable versions only
   ([project-template ADR-0157](project-template/0157-a-pre-release-library-sets-no-package-validation-baseline.md)).
6. **No `NCode.Identity.*` ID.** This repository publishes no package under an `NCode.Identity.*` ID.

## Options considered

- **An API key in a repository secret.** Rejected: it outlives the run and can leak.
- **Required reviewers on the environment.** Rejected: the merge is already a person's review, and a second approval
  stalls a release the merge started.
- **Publishing a subset of packages per release.** Rejected: the packages reference each other at one version.
- **publish.yml with trusted publishing (chosen).**

## Consequences

- Maintainers set up the policy, the `nuget` environment and `NUGET_USER` once, before the release.
- The release that first publishes the packages waits until `NCode.Registration` is on nuget.org, since a package can't
  depend on a project of another repository.
- Every release publishes the nineteen packages together, at one version, with provenance.
- Smell: a package pushed by hand, or an API key secret.

## References

- [`.github/workflows/publish.yml`](../../.github/workflows/publish.yml) — the publishing workflow
- [`.github/workflows/tag-release.yml`](../../.github/workflows/tag-release.yml) — the release that starts it
- [`.github/workflows/release-provenance.yml`](../../.github/workflows/release-provenance.yml) — provenance and SBOM
- [`.github/workflows/raise-baseline.yml`](../../.github/workflows/raise-baseline.yml) — the baseline, for stable
  versions
- [project-template ADR-0135](project-template/0135-packages-are-published-from-a-github-release-through-trusted-publishing.md)
  — trusted publishing
- [project-template ADR-0137](project-template/0137-the-release-workflow-starts-package-publishing.md) — the release
  workflow starts publishing
- [project-template ADR-0139](project-template/0139-releases-carry-build-provenance.md) — build provenance
- [project-template ADR-0157](project-template/0157-a-pre-release-library-sets-no-package-validation-baseline.md) — no
  baseline while pre-release
- [ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md) — the
  one version
- [NCodeGroup/identity ADR-1541](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1541-the-registration-builder-is-ncode-registration-a-standalone-package-in-a-repository-of-its-own.md)
  — `NCode.Registration`
- [Microsoft Learn: trusted publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing) — the
  token exchange (read 2026-12-05)
- [#4](https://github.com/NCodeGroup/Jose/issues/4) (this decision)
