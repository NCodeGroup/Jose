# Roadmap

What NCode.Jose intends to do over the next year. Open issues hold the detail and the current state; this page
is the direction. It is reviewed at least once a year and when a release changes it.

## Scope

NCode.Jose covers what [README.md](README.md) describes. A feature outside that starts as an issue, where the
maintainers say whether it fits.

## Next Twelve Months

- **A stable 1.0.0.** Release 1.0.0, the first stable version of every package the stability decision names as stable,
  once the public API of every package is reviewed and its rules recorded, and a release candidate has proven the
  release path ([#201](https://github.com/NCodeGroup/Jose/issues/201)).
- **Conformance and interoperability.** Test each format against the examples its specification publishes
  ([#190](https://github.com/NCodeGroup/Jose/issues/190)), and prove that tokens, encrypted tokens and JWK Sets pass
  both ways between these packages and Microsoft.IdentityModel
  ([#191](https://github.com/NCodeGroup/Jose/issues/191)).
- **Robustness and performance.** Fuzz the parsers that read untrusted input
  ([#192](https://github.com/NCodeGroup/Jose/issues/192)), and record a benchmark baseline of the hot paths
  ([#193](https://github.com/NCodeGroup/Jose/issues/193)).
- **Guidance for adopters.** Publish on the documentation site a guide to moving from Microsoft.IdentityModel and
  `JwtBearer` ([#195](https://github.com/NCodeGroup/Jose/issues/195)), a list of every supported algorithm generated
  from the code ([#196](https://github.com/NCodeGroup/Jose/issues/196)), a guide to the security considerations
  ([#197](https://github.com/NCodeGroup/Jose/issues/197)), and the support and compatibility policy
  ([#198](https://github.com/NCodeGroup/Jose/issues/198)).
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
