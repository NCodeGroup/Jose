# Roadmap

What NCode.Jose intends to do over the next year. Open issues hold the detail and the current state; this page
is the direction. It is reviewed at least once a year and when a release changes it.

## Scope

NCode.Jose covers what [README.md](README.md) describes. A feature outside that starts as an issue, where the
maintainers say whether it fits.

## Next Twelve Months

1.0.0, the first stable release of every package, shipped in December 2026
([#201](https://github.com/NCodeGroup/Jose/issues/201)), and the conformance, interoperability, robustness and adopter
guidance work this page listed before it is done. The year after it:

- **Stable 1.x releases.** Ship fixes and additions as patch and minor releases of 1.x, each of which keeps every
  application that relies only on what the
  [support and compatibility policy](https://jose.ncode.io/reference/support-policy/) covers compiling and running,
  with package validation comparing each package with a published release of it
  ([#465](https://github.com/NCodeGroup/Jose/issues/465), [docs/api-compatibility.md](docs/api-compatibility.md)).
- **Draft specifications that become RFCs.** The SD-JWT VC and Token Status List APIs implement Internet-Drafts and are
  experimental, behind `NCJEXP0001` and `NCJEXP0002`. When a draft is published as an RFC, a release takes the RFC,
  with a decision record that names it, and that API's experimental attribute goes
  ([ADR-1648](docs/decisions/1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md),
  [ADR-1689](docs/decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)).
- **The next LTS release of .NET.** When Microsoft ships it, the packages move to it before the LTS they target now
  reaches its end of support, as the support and compatibility policy says
  ([ADR-0155](docs/decisions/project-template/0155-dotnet-code-targets-only-lts-releases-and-prose-names-no-dotnet-version.md)).
- **Supply chain.** Keep external inputs pinned and current
  ([ADR-0008](docs/decisions/project-template/0008-external-inputs-are-pinned-and-kept-current.md)),
  and raise the OpenSSF Scorecard score where the repository controls it
  ([ADR-0020](docs/decisions/project-template/0020-github-projects-are-scored-by-openssf-scorecard.md)).
- **OpenSSF Best Practices.** Reach the passing level, then silver, which needs a second owner for continuity
  ([GOVERNANCE.md](GOVERNANCE.md#continuity), [docs/best-practices-badge.md](docs/best-practices-badge.md)). The
  answers only a maintainer can give are tracked in [#162](https://github.com/NCodeGroup/Jose/issues/162) and
  [#75](https://github.com/NCodeGroup/Jose/issues/75).

## Not Planned

- **Post-quantum algorithms whose JOSE or COSE binding is still a draft.** SLH-DSA
  ([#155](https://github.com/NCodeGroup/Jose/issues/155)), HPKE key management
  ([#156](https://github.com/NCodeGroup/Jose/issues/156)), and ML-KEM key management and composite ML-DSA
  ([#157](https://github.com/NCodeGroup/Jose/issues/157)) wait: an algorithm ships once its JOSE or COSE binding is
  published and the .NET LTS release the packages target has a stable primitive for it
  ([ADR-1118](docs/decisions/1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md)),
  and each issue says when its work can start.
- **A mediator.** The packages are a library their caller calls for an answer, with no request pipeline whose sender
  must not know its handlers
  ([ADR-1552](docs/decisions/1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md)).
- **An HTTP server of its own.** The packages issue and validate tokens, and leave every endpoint, transport, grant and
  protocol error response to the caller
  ([ADR-1641](docs/decisions/1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md));
  the ASP.NET Core schemes and the JWK Set endpoint run in the host's own application
  ([ADR-1621](docs/decisions/1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md)).
- **Framework integrations other than ASP.NET Core.** The project rules them out
  ([#194](https://github.com/NCodeGroup/Jose/issues/194)). The one ASP.NET Core integration is the opt-in package
  `NCode.Jwt.AspNetCore`, the only shipping project that references ASP.NET Core, so a consumer outside ASP.NET Core
  takes no shared framework
  ([ADR-1621](docs/decisions/1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md)).
