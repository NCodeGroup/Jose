# 1621. ASP.NET Core support is the opt-in package NCode.Jwt.AspNetCore, the only package that references ASP.NET Core

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group
- **Amends:** 1549, 1557

## Context

No package of the product carries a `FrameworkReference`
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
decision 5), and the target `RequireNCodeJoseBoundary` in `build/NCode.Jose.Boundary.targets` fails a shipping project
that has one
([ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
decision 6). [Project-template ADR-0133](project-template/0133-abstractions-are-framework-free-and-tiered.md) puts types
that need ASP.NET Core in an `*.AspNetCore.Abstractions` package, the only abstractions package with ASP.NET Core's
`FrameworkReference`.

An opt-in package is an implementation package named under what it extends, and keeps its own contracts while no other
package consumes them (ADR-1557 decision 4,
[ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
decision 3); an implementation references only abstractions, foundation and allowed packages (ADR-1557 decision 2). A
package's `FrameworkReference` flows to the projects that reference it.

Microsoft's `Microsoft.AspNetCore.Authentication.JwtBearer` validates through Microsoft.IdentityModel: its project
references `Microsoft.IdentityModel.Protocols.OpenIdConnect`
(`src/Security/Authentication/JwtBearer/src/Microsoft.AspNetCore.Authentication.JwtBearer.csproj`, `dotnet/aspnetcore`
branch `release/10.0`, read 2026-12-12), so its tokens never meet `IJwtValidator`'s stated policy
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md))
or its failure codes
([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)).

The stories that build on these records authenticate bearer tokens (#126), publish a JWK Set (#127), validate against
an authority (#128) and authenticate DPoP-bound tokens (#133).

## Decision

**ASP.NET Core support, the `Bearer` scheme, the `DPoP` scheme and the JWK Set endpoint, is the opt-in package
`NCode.Jwt.AspNetCore`, the only shipping project of the product with a `FrameworkReference`, to
`Microsoft.AspNetCore.App`, and no other package references it.**

1. **The package.** `NCode.Jwt.AspNetCore`, root namespace `NCode.Jwt.AspNetCore` (ADR-1538 decision 5), named under the
   JWT library whose builder its scheme takes
   ([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)).
   It has no `.Abstractions` pair: its options, events and contexts stay in it while no other package consumes them
   (ADR-1557 decision 4).
2. **What it holds.** The `Bearer` scheme
   ([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md),
   [ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md)
   and
   [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)),
   the `DPoP` scheme of RFC 9449 (#133) and the JWK Set endpoint
   ([ADR-1625](1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md)).
3. **The framework reference.** `<FrameworkReference Include="Microsoft.AspNetCore.App" />`, which flows to every
   consumer, so an application that takes the package runs on the ASP.NET Core shared framework.
4. **References.** Abstractions, foundation and allowed packages only, such as `NCode.Jwt.Abstractions`,
   `NCode.Jose.Abstractions`, `NCode.Secrets.Abstractions`, `NCode.Jwk` and the allowed `NCode.Registration`, and
   `NCode.Jose.Discovery.Abstractions` when #128 needs `DiscoveryException` (ADR-1624); never an implementation, such as
   `NCode.Jwt` or `NCode.Jose.Discovery` (ADR-1557 decision 2). It takes no
   `Microsoft.AspNetCore.Authentication.JwtBearer`, `Microsoft.IdentityModel.*` or `System.IdentityModel.Tokens.Jwt`.
5. **Nothing references it.** No package of the product references `NCode.Jwt.AspNetCore`, and no other shipping
   project has a framework reference, so `NCode.Jwt`, `NCode.Jose`, `NCode.Jwk` and every `.Abstractions` package stay
   free of ASP.NET Core. A test or sample project that references `NCode.Jwt.AspNetCore` takes the framework reference
   through it.
6. **The boundary check.** `build/NCode.Jose.Boundary.targets` allows `Microsoft.AspNetCore.App` for
   `NCode.Jwt.AspNetCore` alone, through `Project` metadata as it allows a package, in the story that adds the project
   (#126), and fails every other shipping project with a framework reference. It checks a shipping project alone
   (`IsPackable` is not `false`), so a test or sample project is not refused (ADR-1549 decision 6).
7. **Amends.** This record amends ADR-1557 decision 5 and ADR-1549 decision 6, which hold for every project but
   `NCode.Jwt.AspNetCore`.

## Options considered

- **(a) `NCode.Jose.AspNetCore`.** Rejected: the `NCode.Jose.` prefix names a package the whole product shares
  (ADR-1538 decision 4), and no package shares this one.
- **(b) Two packages, one for the schemes and `NCode.Jwk.AspNetCore` for the endpoint.** Rejected: two projects with
  the framework reference, for an endpoint of few types.
- **(c) A pair with `NCode.Jwt.AspNetCore.Abstractions`, as project-template ADR-0133 names one.** Rejected: no other
  package consumes its contracts; the pair follows when one does (ADR-1557 decision 4).
- **(d) A scheme over `Microsoft.AspNetCore.Authentication.JwtBearer`.** Rejected: its validation is
  Microsoft.IdentityModel's, not `IJwtValidator`'s, and #126 rules it out.
- **(e) The scheme inside `NCode.Jwt`.** Rejected: every JWT consumer, a console or a worker included, would take the
  shared framework.
- **(f) One opt-in package with the only framework reference.** Chosen.

## Consequences

- A consumer outside ASP.NET Core takes no shared framework; a host takes one package for its schemes and its JWK Set
  endpoint.
- Smell: a framework reference in another shipping project, a product package that references `NCode.Jwt.AspNetCore`,
  or an implementation package referenced from it.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — JWTs are validated under the caller's stated policy
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — package naming
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the boundary check, amended by this record
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — abstractions and implementation pairs, amended by this record
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md): A JWT
  validation failure carries a machine-readable code set where the failure is detected
  — the validation failure codes
- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md),
  [ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md),
  [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)
  and
  [ADR-1625](1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md)
  — what the package holds
- [project-template ADR-0133](project-template/0133-abstractions-are-framework-free-and-tiered.md) — the
  `*.AspNetCore.Abstractions` package
- `build/NCode.Jose.Boundary.targets` (the target `RequireNCodeJoseBoundary`)
- `src/Security/Authentication/JwtBearer/src/Microsoft.AspNetCore.Authentication.JwtBearer.csproj` (`dotnet/aspnetcore`
  branch `release/10.0`, read 2026-12-12)
- RFC 9449 (DPoP)
- [#125](https://github.com/NCodeGroup/Jose/issues/125) (this decision)
