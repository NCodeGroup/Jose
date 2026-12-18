# Security Policy

## Report a Vulnerability

Report a vulnerability in NCode.Jose privately. Never put it in a public issue, pull request or discussion: that tells attackers about it before a fix exists.

On the repository's **Security** tab, choose **Report a vulnerability**. The report reaches the maintainers only, and the fix is discussed in a private security advisory until it is released. If the tab has no such button, open an issue that asks for a private contact, and leave out every detail of the vulnerability.

Include:

- what is affected: the package and its version, and the file, endpoint or feature;
- how to reproduce it, as steps or a proof of concept;
- what it lets an attacker do;
- any fix or mitigation you know of, and how you'd like to be credited.

## What to Expect

- An acknowledgement of the report within 14 days, then whether it is confirmed.
- A fix developed in private and released as soon as it is ready, with an entry under `### Security` in the changelog.
- Disclosure coordinated with you: the security advisory is published once the fix is released. Keep the details private until then.
- Credit for the report in the advisory, unless you'd rather not be named.

## Supported Versions

From 1.0.0, the latest minor version of the current major version gets every fix, and the latest minor version of the previous major version gets security fixes for 180 days after the next major version's first release. A security fix ships as the next patch version of each, or as the next minor version when it adds a public member, also when it refuses an input, a key or a token that the version it fixes accepts, and its advisory names each patched version. Before 1.0.0, only the latest release gets fixes, and a release candidate, such as `1.0.0-rc.1`, gets none. [ADR-1703](docs/decisions/1703-a-security-fix-ships-as-a-patch-of-the-current-majors-latest-minor-and-of-the-previous-majors-for-180-days-after-the-next-major.md) decides which versions get fixes and how a fix is versioned.

| Version | Fixes |
| --- | --- |
| The latest minor of the current major, such as 2.3.x while 2.3 is the newest minor | Every fix |
| The latest minor of the previous major, such as 1.8.x, for 180 days after 2.0.0 is released | Security fixes only |
| Every older version | None |

The [support and compatibility policy](https://jose.ncode.io/reference/support-policy/) on the documentation site says what a version number promises, which .NET releases the packages target and how a public API is deprecated and removed.

## Verify a Package

The packages are built in CI from a tagged commit of this repository, deterministically and with Source Link. Once the one-time setup that `.github/workflows/publish.yml` describes in its header is done, they reach nuget.org only through that workflow, which publishes them from a published GitHub release through nuget.org trusted publishing: no long-lived API key exists, and each package's version is its release's tag.

- Each package's PDB maps every source file to its commit in this repository, and its symbol package (`.snupkg`) is on the nuget.org symbol server. With Source Link and the nuget.org symbol server turned on in your debugger, you step into the exact source a package was built from. NuGet Package Explorer shows whether a package's Source Link and deterministic build are valid.
- nuget.org signs every package it accepts: `dotnet nuget verify --all <package>.nupkg` checks that signature.
- Each release carries build provenance: `gh attestation verify <package>.nupkg --repo OWNER/REPO` checks that a package was built by this repository's workflows from the tagged commit. Replace OWNER/REPO with this repository's path.

## Verify a Release

While the repository is public, the Tag and publish release workflow signs each release tag with [gitsign](https://github.com/sigstore/gitsign), through Sigstore's keyless signing, so no signing key exists to leak. With gitsign installed, check a tag in a clone of the repository, replacing OWNER/REPO with its path:

```shell
gitsign verify-tag --certificate-identity https://github.com/OWNER/REPO/.github/workflows/tag-release.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com <tag>
```

## Scope

In scope: the code, build and CI configuration in this repository and the packages built from it, including a vulnerability that comes from how NCode.Jose uses a dependency.

Out of scope: a vulnerability in a dependency itself. Report it to that project. Once it publishes a fix, an issue or pull request here that moves to the fixed version is welcome, though Dependabot usually proposes it first.

## Use the Packages Safely

The [Security considerations](https://jose.ncode.io/guides/security-considerations/) guide says what an application decides to use the packages safely: the algorithms it accepts, how it rotates and fetches keys, how long a token may live and whether it may be used twice, the limits on JWE compression and message sizes, what the packages log and trace, and how NCode.Secrets keeps keys protected in memory.
