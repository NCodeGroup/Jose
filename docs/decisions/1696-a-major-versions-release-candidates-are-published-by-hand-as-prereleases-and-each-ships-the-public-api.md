# 1696. A major version's release candidates are published by hand as prereleases, and each ships the public API

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** NCode Group
- **Amends:** 1689
- **Supersedes:** [project-template ADR-0075](project-template/0075-a-releases-version-carries-no-prerelease-label.md),
  decision 3, for a major version's release candidates

## Context

[Project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
says that a release candidate gates a major version, and that a tag such as `v1.2.3-rc.1` names a prerelease.
[Project-template ADR-0075](project-template/0075-a-releases-version-carries-no-prerelease-label.md) gives a release a
`major.minor.patch` version: `.template/Publish-Release.ps1`, which `.github/workflows/tag-release.yml` runs as a pull
request merges, refuses a `Release:` line with a prerelease label and tags nothing, and it counts only a tag shaped
like `v1.2.3` as a version tag, as `.template/Get-PlanState.ps1` does. Its decision 3 says that nuget.org gets
releases only, and its decision 4 lets only the container image and Helm chart workflows take a labelled tag that a
person makes and publishes by hand, so it gives a package no such path. The template owns both scripts and the
workflow.

`.github/workflows/publish.yml` runs when a GitHub release is published. It takes a tag such as `v1.2.3` or
`v1.2.3-rc.1`, packs every package at the tag's version, which `version.json` must hold, pushes the packages to
nuget.org, attaches them and their provenance to the release, and raises the package validation baseline only for a
version without a label. A release that `tag-release.yml` publishes with the workflow's token starts it through
`workflow_dispatch`; a release a person publishes starts it through its `release` trigger. The `Protect release tags`
ruleset refuses the deletion and the update of each tag that matches `refs/tags/v*`, and the `nuget` environment
takes those tags (read 2026-12-16).

[ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)
makes every package stable from 1.0.0, at one version with no prerelease label. nuget.org lists each of the eighteen
package IDs at 0.75.0, its newest version, and none at 1.0.0 or later (read 2026-12-16). Before 1.0.0, the public API
may stay in each project's `PublicAPI.Unshipped.txt`, and `./build/Update-PublicApi.ps1 -Release` moves it into
`PublicAPI.Shipped.txt` ([docs/api-compatibility.md](../api-compatibility.md)). GitHub refuses a release description
longer than 125,000 characters; the notes that `./.template/Publish-Release.ps1 -Notes v1.0.0` writes are 103,774
characters long (read 2026-12-16).

## Decision

**Before a major version's first release, its release candidates go to nuget.org as prereleases, tagged and published
by hand once the change that prepares each one merges; that change sets `version.json` to the candidate's version and
ships the public API, and its merge releases nothing.**

1. **The version.** A release candidate's version is `<major>.0.0-rc.<n>`, with `n` from 1, such as `1.0.0-rc.1`, and
   its tag is `v` and that version. Every package carries it, as ADR-1689 decision 2 says of every version. It is a
   prerelease, which nuget.org lists as one, and not a release: ADR-1689 decision 1's rule that a released package
   carries no prerelease label holds for every release.
2. **The change that prepares it.** It sets `version` in `version.json` to the candidate's version and runs
   `./build/Update-PublicApi.ps1 -Release`, so each `PublicAPI.Shipped.txt` lists the candidate's API and each
   `PublicAPI.Unshipped.txt` shows what changes after it, which the major version's own release moves in turn. Its
   pull request has no `Release:` line: `Publish-Release.ps1` refuses a labelled one, and an unlabelled one would
   release the major version itself. Its merge tags and publishes nothing.
3. **Publishing it.** Once every Actions run on the merge commit has passed, a maintainer writes the notes that the
   major version would publish from that commit, with `./.template/Publish-Release.ps1 -Notes v<major>.0.0`, pushes
   the annotated tag on the merge commit, and publishes a GitHub release for the tag, marked as a prerelease and not
   as the latest, with those notes, as [docs/api-compatibility.md](../api-compatibility.md) says. The release's
   publication starts `publish.yml`, which publishes the packages and raises no baseline for them
   ([project-template ADR-0157](project-template/0157-a-pre-release-library-sets-no-package-validation-baseline.md)).
4. **What it leaves as it is.** The changelog gets no section for a candidate, and the scripts count its tag as no
   version tag, so the project stays pre-release, as `AGENTS.md`'s Landing section says, until the major version's
   release. A candidate keeps no compatibility and gets no fixes: the next candidate or the major version replaces
   it. A plan with a `Release:` line that lands after it releases its `0.y.z` version and sets `version.json` to it,
   dropping the candidate's label (project-template ADR-0075 decision 3).

## Options considered

- **A labelled `Release:` line, tagged and published by `tag-release.yml` as the pull request merges.** Rejected:
  `Publish-Release.ps1` refuses it and tags nothing, and the template owns the script and the workflow.
- **A workflow of the project's own that tags and publishes a candidate.** Rejected: `publish.yml` and a release a
  person publishes already do it, for a step a major version takes a few times; an automated path belongs in the
  template, which owns the release scripts.
- **No release candidate, 1.0.0 directly.** Rejected: ADR-0136 gates a major version with one, and the first 1.x
  pack, API move and nuget.org publication would then happen in the release whose version nuget.org keeps for good.
- **A candidate that leaves the API in `PublicAPI.Unshipped.txt`.** Rejected: it doesn't try the API move the major
  version makes, and the changes after the candidate wouldn't show apart from it.
- **By hand, as a prerelease, with the API shipped (chosen).**

## Consequences

- A candidate's tag and packages are permanent: the ruleset keeps the tag, and nuget.org never takes a version twice,
  so a candidate with a fault is followed by the next one, never replaced.
- A candidate's tag is annotated, not signed with gitsign as `tag-release.yml` signs a release's tag
  ([project-template ADR-0028](project-template/0028-github-releases-are-immutable-and-their-tags-signed.md)); the
  provenance that `publish.yml` attaches names the workflow run that built the packages.
- After a candidate, removing a member it shipped takes a `*REMOVED*` line in `PublicAPI.Unshipped.txt`.
- Each package's release notes on nuget.org link `CHANGELOG.md`, whose catalog lacks the entries still in
  `changelog.d/` until the major version's release moves them there; the candidate's GitHub release holds every
  entry.
- The notes grow with the catalog: once they pass GitHub's 125,000-character limit, the candidate's release attaches
  them as a file, and its description says so.
- Smell: a labelled `Release:` line; a candidate's tag on a commit other than its pull request's merge commit, or on
  one whose `version.json` holds another version; a candidate that leaves an entry in a `PublicAPI.Unshipped.txt`.

## References

- [ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)
  — every package stable at one version (amended)
- [project-template ADR-0075](project-template/0075-a-releases-version-carries-no-prerelease-label.md),
  [project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
  and
  [project-template ADR-0157](project-template/0157-a-pre-release-library-sets-no-package-validation-baseline.md)
- [docs/api-compatibility.md](../api-compatibility.md) — the commands that publish a candidate
- [NCodeGroup/project-template#1410](https://github.com/NCodeGroup/project-template/issues/1410) — the template's two
  statements of the rule on a prerelease label
- [#199](https://github.com/NCodeGroup/Jose/issues/199) (this decision)
