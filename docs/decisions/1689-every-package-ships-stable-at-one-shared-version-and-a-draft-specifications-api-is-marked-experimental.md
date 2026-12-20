# 1689. Every package ships stable at one shared version, and a draft specification's API is marked experimental

- **Status:** Accepted (amended by 1696, 1698)
- **Date:** 2026-12-15
- **Deciders:** NCode Group

## Context

The repository packs eighteen packages, one for each project under `src/`, where every project packs
([ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)).
The root [`version.json`](../../version.json) gives each of them its version through Nerdbank.GitVersioning
([ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)
decision 2), and `.github/workflows/publish.yml` packs every packable project at the version its release tag names
([ADR-1550](1550-every-package-of-the-product-is-published-by-publish-yml-through-nuget-org-trusted-publishing.md)).
nuget.org lists each of the eighteen package IDs with 0.y.z versions only, and the newest version is the same for
each (read 2026-12-15). A release's version carries no prerelease label
([project-template ADR-0075](project-template/0075-a-releases-version-carries-no-prerelease-label.md)).

The opt-in packages implement published RFCs: EdDSA and the X25519 and X448 key agreements (RFC 8032, RFC 8037,
RFC 7748) in `NCode.Jose.EdDsa`, `ES256K` (RFC 8812) in `NCode.Jose.Secp256k1`, DPoP for `HttpClient` (RFC 9449) in
`NCode.Jose.DPoP.Http`, and the Bearer and DPoP schemes (RFC 6750, RFC 9449) in `NCode.Jwt.AspNetCore`. Two
capabilities follow Internet-Drafts: SD-JWT VC and the Token Status List, at the revisions
[ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md)
pins, whose decision 5 takes a later revision that changes a value or a rule in a plan that changes the code. Their
public types and members are in `NCode.Jose.Abstractions`, `NCode.Jwt.Abstractions`, `NCode.Jwt.SdJwt`,
`NCode.Cwt.Abstractions`, `NCode.Jose.Discovery.Abstractions` and `NCode.Jose.Discovery`, as the `PublicAPI.*.txt`
files list them (read 2026-12-15).

.NET's `ExperimentalAttribute` marks an API that isn't stable yet: the compiler reports an error where code uses it,
until that code's project suppresses the attribute's diagnostic ID. Microsoft's guidance for a stable package that
contains preview-quality APIs is to mark them with it, with a diagnostic ID of the library's own for each independent
feature ([Preview APIs](https://learn.microsoft.com/dotnet/fundamentals/runtime-libraries/preview-apis), read
2026-12-15).

An application runs one version of each package in its dependency graph, so a breaking change between two versions of
a package that two libraries share can fail at run time
([Dependencies and .NET libraries](https://learn.microsoft.com/dotnet/standard/library-guidance/dependencies), read
2026-12-15). `dotnet pack` reports NU5104 for a stable package with a prerelease dependency, and
`build/ProjectTemplate.props` turns warnings into errors. An experiment on 2026-12-15 packed a project with
`TreatWarningsAsErrors` at a stable version over a `0.1.0-beta` project reference, and the pack failed with
`error NU5104`; over a `0.1.0` one, it packed with no warning, since a 0.y.z version carries no prerelease label.

The types of three NCodeGroup packages appear in the packages' public API: NCode.Registration's,
NCode.Secrets.Abstractions' and NCode.PropertyBag's (read 2026-12-15). `Directory.Packages.props` pins each NCodeGroup
package a shipping package references, those three and NCode.Buffers, NCode.Disposables, NCode.LiveCollections and
NCode.LiveCollections.Abstractions, at a version of major 1 or more (read 2026-12-15).

## Decision

**Every package the repository packs is stable from the product's first stable release, and all of them carry one
version that moves as one; a public API that follows an Internet-Draft is marked experimental inside its stable
package, and a stable release depends only on stable NCodeGroup packages.**

1. **Every package is stable.** From the first stable release, each package below ships with a version of major 1 or
   more and no prerelease label, and none stays pre-release. The third column names the experimental APIs that
   decision 3 marks.

   | Package | Status | Experimental APIs |
   | --- | --- | --- |
   | `NCode.Cose` | Stable | None |
   | `NCode.Cose.Abstractions` | Stable | None |
   | `NCode.Cwt` | Stable | None |
   | `NCode.Cwt.Abstractions` | Stable | Token Status List |
   | `NCode.Jose` | Stable | None |
   | `NCode.Jose.Abstractions` | Stable | SD-JWT VC, Token Status List |
   | `NCode.Jose.Discovery` | Stable | Token Status List |
   | `NCode.Jose.Discovery.Abstractions` | Stable | SD-JWT VC, Token Status List |
   | `NCode.Jose.DPoP.Http` | Stable | None |
   | `NCode.Jose.EdDsa` | Stable | None |
   | `NCode.Jose.Json` | Stable | None |
   | `NCode.Jose.Secp256k1` | Stable | None |
   | `NCode.Jose.Time` | Stable | None |
   | `NCode.Jwk` | Stable | None |
   | `NCode.Jwt` | Stable | None |
   | `NCode.Jwt.Abstractions` | Stable | Token Status List |
   | `NCode.Jwt.AspNetCore` | Stable | None |
   | `NCode.Jwt.SdJwt` | Stable | SD-JWT VC, Token Status List |

2. **One version, moving as one.** Every package carries the root `version.json`'s version, and every release
   publishes every package at that version, whether its code changed or not; no package releases on its own. A
   release's raise is the largest any one package needs under
   [project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md):
   a breaking change in one package is a major version of all of them, an addition in one a minor version, and a fix
   a patch. A package the product adds after its first stable release first ships at the version of the release that
   adds it.
3. **An API that follows an Internet-Draft is experimental.** Each public type and member that exists to implement an
   Internet-Draft carries `System.Diagnostics.CodeAnalysis.ExperimentalAttribute`, with one diagnostic ID per draft:
   `NCJEXP0001` for SD-JWT VC and `NCJEXP0002` for the Token Status List. The code adds the attributes before the
   first stable release, since adding one to a stable API breaks its callers. An experimental API is outside the
   compatibility rules of
   [project-template ADR-0131](project-template/0131-public-api-is-tracked-and-evolves-compatibly.md) and ADR-0136: a
   minor release may change or remove it. The plan that takes a draft's RFC in its place, as ADR-1648 decision 5
   says, removes that draft's attribute. A package whose whole public API follows a draft carries the attribute on its
   assembly, ships at the shared version with no prerelease label, and its README says it is experimental; none of
   the eighteen is such a package.
4. **A stable release depends only on stable NCodeGroup packages.** From the first stable release,
   `Directory.Packages.props` pins every NCodeGroup package a shipping package references at a version of major 1 or
   more with no prerelease label. NU5104 fails the pack of a package with a labelled dependency, and review refuses a
   0.y.z one. A capability that needs an NCodeGroup package below 1.0.0 waits for that package's first stable
   release.
5. **A dependency's major version moves only with the product's.** A later major version of an NCodeGroup package
   the packages reference is taken only in a major release of the product: for NCode.Registration,
   NCode.Secrets.Abstractions and NCode.PropertyBag it changes the product's public API, and for the others it can
   break an application that references the same package directly. The one exception is a security advisory whose
   fix ships only in that major: the release that takes it names the advisory.

## Options considered

- **Some packages pre-release, such as the opt-in ones, with a prerelease label of their own.** Rejected: the opt-in
  packages implement published RFCs, a label needs a version of the package's own, which decision 2 rejects, and a
  stable package that references a labelled one fails its pack with NU5104.
- **A version of each package's own, so a package releases alone.** Rejected: `publish.yml` packs every package at
  its release tag's version, so a version of each package's own needs a tag and a release for each, and a consumer
  aligns eighteen versions by hand instead of one.
- **Draft APIs stable, with a draft revision's change released as a major version.** Rejected: one revision of one
  draft would move every package to a major version.
- **Draft APIs left out of the stable packages until their RFCs.** Rejected: ADR-1648 ships them at pinned
  revisions, and leaving them out takes capabilities out of the packages.
- **A stable release over an NCodeGroup package below 1.0.0.** Rejected: that package may break in any release, and
  the product's consumers would take the break through a stable package.
- **All stable at one version, draft APIs experimental, stable NCodeGroup dependencies (chosen).**

## Consequences

- A consumer takes every NCode.Jose package at one version, and each package's dependencies on the others name that
  version.
- An unchanged package gets a version with each release, which nuget.org lists with no change in it.
- A break in one package is a major version of all eighteen.
- A caller of an SD-JWT VC or Token Status List API suppresses `NCJEXP0001` or `NCJEXP0002`, and so accepts a change
  to it in a minor release.
- Smell: two packages at different versions; a prerelease label on a released package; a public SD-JWT VC or Token
  Status List type or member without its `ExperimentalAttribute` from the first stable release; an NCodeGroup package
  below 1.0.0 that a shipping package references; or a later major version of an NCodeGroup dependency in a minor or
  patch release that names no advisory.

## References

- [ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md) — one
  version from `version.json`, at major 0 until the first stable release
- [ADR-1550](1550-every-package-of-the-product-is-published-by-publish-yml-through-nuget-org-trusted-publishing.md):
  Every package of the product is published by publish.yml through nuget.org trusted publishing
  — `publish.yml` publishes every package
- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — every project under `src/` packs
- [ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md):
  SD-JWT VC implements draft 28 and Token Status List draft 21, and a later revision is taken by a record of its own
  and
  [ADR-1649](1649-the-sd-jwt-vc-profile-stays-in-ncode-jwt-sdjwt-and-the-token-status-list-spans-ncode-jose-abstractions-ncode-jwt-and-ncode-cwt.md)
  — the Internet-Draft revisions and the packages that hold them
- [project-template ADR-0015](project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md) — the
  pre-release project
- [project-template ADR-0075](project-template/0075-a-releases-version-carries-no-prerelease-label.md) — no
  prerelease label
- [project-template ADR-0131](project-template/0131-public-api-is-tracked-and-evolves-compatibly.md) and
  [project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
  — the compatibility rules and Semantic Versioning
- [Preview APIs](https://learn.microsoft.com/dotnet/fundamentals/runtime-libraries/preview-apis) —
  `ExperimentalAttribute` in a stable library
- [Dependencies and .NET libraries](https://learn.microsoft.com/dotnet/standard/library-guidance/dependencies) —
  diamond dependencies
- [NuGet Warning NU5104](https://learn.microsoft.com/nuget/reference/errors-and-warnings/nu5104) — a stable package
  with a prerelease dependency
- [#189](https://github.com/NCodeGroup/Jose/issues/189) (this decision)
