# 1703. A security fix ships as a patch of the current major's latest minor, and of the previous major's for 180 days after the next major

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** NCode Group
- **Supersedes:** [project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md),
  its rule that a change to validation or security behavior a consumer can observe is a major version, for a security
  fix

## Context

[SECURITY.md](../../SECURITY.md) and the
[support and compatibility policy](https://jose.ncode.io/reference/support-policy/) say which versions get security
fixes and how a fix is versioned, and this record decides both.

[Project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
makes a fix a patch version, and a change to validation or security behavior that a consumer can observe a major
version, even when no signature changes. A security fix is often such a change: it refuses an input, a key or a token
that the version it fixes accepts, so the two rules give it two versions. Semantic Versioning 2.0.0 gives a patch
version to backward compatible bug fixes, a bug fix being "an internal change that fixes incorrect behavior", and a
minor version to new public API and to each deprecation (read 2026-12-17).

[Project-template ADR-0131](project-template/0131-public-api-is-tracked-and-evolves-compatibly.md) and ADR-0136 mark a
public member `[Obsolete]` in a minor version and remove it in the next major, so a minor or patch upgrade within a
major is a drop-in replacement, while an upgrade to the next major can take work.
[ADR-1696](1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md)
gives a release candidate no fixes, and before 1.0.0 the packages keep no compatibility
([ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md),
[project-template ADR-0015](project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md)).

Two JOSE libraries publish such a window (read 2026-12-17). Microsoft.IdentityModel supports the last release of a
major version for 180 days after the next major version, or for the lifetime of the .NET LTS release it ships with,
whichever is longer, and gives security fixes only to the latest release of the latest major and, in that overlap, of
the previous major
([its support policy](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/dev/supportPolicy.md),
last updated 2025-05-08). panva/jose supports one major version with security updates, and determines its end of
life before its successor's release ([its security policy](https://github.com/panva/jose/blob/main/SECURITY.md)).

A release is made from the default branch as its pull request merges
([project-template ADR-0016](project-template/0016-releases-are-tagged-and-published-when-their-pull-request-merges.md)).
A version off the default branch publishes only from a protected release line, a branch whose rulesets require a pull
request and refuse force pushes and deletion, where a person tags the merge commit and publishes the release
([project-template ADR-0074](project-template/0074-images-publish-from-protected-release-lines-and-only-where-releases-publish-and-their-check-caches-layers.md)
decisions 1 and 2). `.github/workflows/publish.yml` refuses a tag on any other commit, and
`.github/workflows/raise-baseline.yml` pushes no raise when the default branch already has that version's package
validation baseline or a later one.

## Decision

**From 1.0.0, the latest minor version of the current major version gets every fix, and the latest minor version of
the previous major version gets security fixes for 180 days after the next major version's first release. A security
fix ships as the next patch version of each, also when it changes validation or security behavior that a consumer can
observe.**

1. **The current major.** Its latest minor version gets every fix, a security fix included, in the next release from
   the default branch. An older minor version of it gets none: a minor or patch upgrade is a drop-in replacement, so
   that release reaches every consumer of the major.
2. **The previous major.** Once a major version is released, such as 2.0.0, the latest minor version of the major
   before it, such as 1.8, gets security fixes and no other fix for 180 days from that release's date, then none. An
   earlier major version gets none.
3. **Before 1.0.0.** Only the latest release gets fixes, and a release candidate, such as `1.0.0-rc.1`, gets none
   (ADR-1696).
4. **The version of a security fix.** A security fix is the next patch version of each line it ships in, also when it
   refuses an input, a key or a token that the version it fixes accepts. This supersedes ADR-0136's rule that such a
   change is a major version, for a security fix alone: any other change to validation or security behavior that a
   consumer can observe is a major version.
5. **What a security fix changes.** It is the narrowest change that closes the vulnerability. It removes and changes
   no public type, member or signature, and keeps every setting. A fix that adds a public member, such as a setting
   that bounds what it refuses, is the next minor version of its line instead, which becomes that line's latest minor
   version. When only removing a member would close the vulnerability, the fix makes the member refuse the unsafe use
   with an exception or failure code the member already documents, and a later minor version marks it `[Obsolete]`,
   as ADR-0131 says. No setting turns a security fix off. A release that takes a later major version of an NCodeGroup
   dependency for that dependency's advisory, as
   [ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)
   decision 5 allows, is versioned by this rule too.
6. **How it reaches the previous major.** The fix lands on the default branch first. The previous major's release
   line is `release/v<major>`, such as `release/v1`, made by a person from that major's last release tag when its
   first fix needs it, and protected by a ruleset over `refs/heads/release/v*` that requires a pull request and
   refuses force pushes and deletion. A pull request takes the fix into the line, and once it merges a person tags
   the merge commit and publishes the release, not marked as the latest, as ADR-0074 decision 2 says.
7. **What it says.** The fix's changelog entry is under `### Security` and names the advisory, and when the fix
   refuses something the version it fixes accepts, the entry says what the fix refuses and what an application
   changes. The advisory names the patched version of each line.

## Options considered

Which versions get security fixes:

- **Only the latest minor version of the current major.** Rejected: on the day a vulnerability is published, a
  consumer of the previous major has to take a major upgrade, with its breaks, to be safe.
- **The previous major's latest minor too, for the lifetime of a .NET LTS release**, as Microsoft.IdentityModel does
  for a major that ships with .NET. Rejected: NCode.Jose ships with no .NET release, and such an overlap keeps two
  lines taking every security fix for years.
- **Every minor version of a supported major.** Rejected: a minor or patch upgrade within a major is a drop-in
  replacement, so a fix in its latest minor version reaches every consumer of the major.
- **The current major's latest minor, and the previous major's for 180 days (chosen).** A consumer gets 180 days to
  move to the next major, the overlap Microsoft.IdentityModel gives a major that ships with no .NET LTS release, and
  ADR-0074's release lines carry the fix.

How a security fix is versioned:

- **A major version, as ADR-0136's rule on observable behavior says.** Rejected: no consumer gets the fix as a
  drop-in upgrade, and the previous major's line, which takes no major version, gets none.
- **A patch with a setting that restores what the fix closes.** Rejected: the vulnerability stays one setting away,
  and the setting is a public member, which a patch doesn't add.
- **The next patch version of each line, or the next minor version when it adds a public member (chosen).** Semantic
  Versioning gives a fix of incorrect behavior a patch version and new public API a minor version, and every
  supported consumer takes the fix as a drop-in upgrade.

## Consequences

- A consumer of the current major gets each security fix in its latest patch, and a consumer of the previous major
  has 180 days after the next major's release to move to it.
- A security fix's patch can refuse an input, a key or a token that the version before it accepts; its changelog
  entry and its advisory say what.
- For 180 days after each major release, a security fix is made twice: on the default branch and on the release
  line.
- The first fix after a major release needs a release line and its ruleset, which a person creates.
- Smell: a security fix released as a major version; a patch that removes or changes a public signature; a setting
  that turns a security fix off; a fix released on a line whose 180 days have passed.

## References

- [SECURITY.md](../../SECURITY.md) and the
  [support and compatibility policy](https://jose.ncode.io/reference/support-policy/), which state this policy
- [project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
  — the version number (superseded for a security fix) and
  [project-template ADR-0131](project-template/0131-public-api-is-tracked-and-evolves-compatibly.md) — deprecation
- [project-template ADR-0074](project-template/0074-images-publish-from-protected-release-lines-and-only-where-releases-publish-and-their-check-caches-layers.md)
  — protected release lines and their releases by hand
- [ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md):
  Every package ships stable at one shared version, and a draft specification's API is marked experimental
  — decision 5 and
  [ADR-1696](1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md)
- [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
