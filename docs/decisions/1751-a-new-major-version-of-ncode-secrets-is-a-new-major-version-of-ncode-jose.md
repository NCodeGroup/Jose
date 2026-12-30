# 1751. A new major version of NCode.Secrets is a new major version of NCode.Jose

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** NCode Group

## Context

Every package of NCode.Jose references `NCode.Secrets.Abstractions`, and 114 lines of their `PublicAPI.Shipped.txt`
files name its types, such as `SecretKey`, so a caller compiles against NCode.Secrets through NCode.Jose's own API.
[ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)
decision 6 takes each NCode.Secrets release in the pull request that needs it, and
[ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)
decision 5 takes a later major version of an NCodeGroup package the packages reference only in a major release of
NCode.Jose. The assembly version moves only with the major version
([project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)).

NCode.Secrets 2.0.0
([NCodeGroup/Secrets ADR-1747](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1747-ncode-secrets-2-0-drops-the-forwarded-and-obsolete-types-and-lands-one-story-at-a-time-on-main.md))
splits `IRemoteKeyProvider` into one contract per operation and replaces `RemoteKeyBinding.Provider` with
`RemoteKeyBinding.Services`, and NCode.Secrets ships no further 1.x release. NCode.Jose reaches those contracts only
through NCode.Secrets' own key operations, so its sources build against 2.0.0 unchanged; its tests mock the provider.
A major version is also the one release that may drop a member, and NCode.Jose has no `[Obsolete]` member, no entry
in a `PublicAPI.Unshipped.txt` and no note that a member waits for a major version (read 2026-12-30).
[Project-template ADR-0934](project-template/0934-a-release-candidate-is-a-prerelease-a-person-makes-by-hand.md)
leaves a major version's release candidate to a person, who publishes it by hand as
[ADR-1696](1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md)
says.

## Decision

**NCode.Jose takes each new major version of NCode.Secrets in a major version of its own, even when no member of
its own changes: 2.0.0 is built on NCode.Secrets 2.0.0, drops and changes no member of its own, and ships without a
release candidate.**

1. **The rule.** A new major version of NCode.Secrets is a new major version of NCode.Jose, which every package
   takes together, as ADR-1689 decision 2 says of every version. A caller that upgrades NCode.Jose moves to that
   major version of NCode.Secrets with it, so the release has an upgrade guide,
   `docs/site/guides/upgrade-to-<major>.mdx`, that says what the caller does and links NCode.Secrets' guide.
2. **2.0.0.** `Directory.Packages.props` pins `NCode.Secrets`, `NCode.Secrets.Abstractions` and
   `NCode.Secrets.AwsKms` at 2.0.0. The tests mock each contract they call, `IRemoteKeySigner`,
   `IRemoteKeyDecryptor`, `IRemoteKeyAgreement` or `IRemoteKeyDecapsulator`, and build a binding's `Services` with
   `RemoteKeyServices.Create`; no test type imitates the 1.x provider.
3. **Nothing of its own goes.** 2.0.0 has no member to drop or change, so its public API is that of 1.27.0. A member
   that should go later is marked `[Obsolete]` in a 2.x minor version and removed in 3.0.0.
4. **No release candidate.** NCode.Jose's own API doesn't change, so a candidate would try only what the build and
   tests of 2.0.0 against NCode.Secrets 2.0.0 try, and what NCode.Secrets' trial against local packs of NCode.Jose
   tried (NCodeGroup/Secrets ADR-1747 decision 4).

## Options considered

- **A minor version of NCode.Jose on NCode.Secrets 2.0.** Rejected: NCode.Jose's API names NCode.Secrets types, so a
  caller that references NCode.Secrets 1.x itself breaks, which ADR-1689 decision 5 forbids outside a major version.
- **Stay on NCode.Secrets 1.x.** Rejected: NCode.Secrets ships no further 1.x release, so its fixes would stop
  reaching NCode.Jose.
- **A test type that imitates `IRemoteKeyProvider` over the new contracts.** Rejected: the tests would try a type no
  caller has, and the contracts are what NCode.Jose's operations reach.
- **A release candidate first.** Rejected, as decision 4 says.
- **A major version that drops nothing and has no candidate (chosen).**

## Consequences

- Each new major version of NCode.Secrets brings a major version of NCode.Jose and an upgrade guide, even with no
  change to NCode.Jose's own members.
- A library compiled against NCode.Jose 1.x is rebuilt before an application references it beside 2.0.
- The support policy's security fixes for the latest 1.x release are a branch from its tag, on NCode.Secrets 1.x.
- Smell: a later major version of an NCode.Secrets package in a minor or patch release of NCode.Jose; a test type
  that imitates a contract NCode.Secrets removed; a major version of NCode.Jose without an upgrade guide.

## References

- [ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md),
  [ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)
  and
  [ADR-1696](1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md)
- [Project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
  and [project-template ADR-0934](project-template/0934-a-release-candidate-is-a-prerelease-a-person-makes-by-hand.md)
- [NCodeGroup/Secrets ADR-1747](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1747-ncode-secrets-2-0-drops-the-forwarded-and-obsolete-types-and-lands-one-story-at-a-time-on-main.md)
- [Upgrade from 1.x to 2.0](../site/guides/upgrade-to-2.mdx) and the [support policy](../site/reference/support-policy.mdx)
- [#639](https://github.com/NCodeGroup/Jose/issues/639)
