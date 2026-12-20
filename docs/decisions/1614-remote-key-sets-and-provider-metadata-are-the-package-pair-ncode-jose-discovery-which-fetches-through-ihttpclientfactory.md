# 1614. Remote key sets and provider metadata are the package pair NCode.Jose.Discovery, which fetches through IHttpClientFactory

- **Status:** Accepted (amended by 1633)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

No package of the product makes an outbound HTTP call or references an HTTP package: `src/` holds no `HttpClient` at
`origin/main` `c8f0e68`
([ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 1). `NCode.Jwk` is a foundation package free of dependency injection
([ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)
decision 1), and a foundation package references only foundation and allowed packages
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
decision 3).

The JWT validator takes keys from `JwtValidationParameters.ValidationKeys` or from the delegate
`ResolveValidationKeysAsync` (`src/NCode.Jwt.Abstractions/Validation/JwtValidationDelegates.cs`), which returns
`SecretKey` instances; the CWT validator has `CwtValidationParameters.ResolveValidationKeysAsync`. Turning a public JWK
into a `SecretKey` takes `IJsonWebKeyProjectionCatalog` of `NCode.Jose.Abstractions` and the key model's
`ISecretKeyTypeCatalog`, both registered by `AddJoseLibrary()`
([ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)
decision 4), as `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs` does.

The stories that build on these records fetch a key set for JWT validation (#123), read an issuer's metadata (#124),
point ASP.NET Core bearer authentication at an authority (#128) and measure fetches (#137).

`IHttpClientFactory` and `AddHttpClient` are in `Microsoft.Extensions.Http`, which at 10.0.16 depends only on
`Microsoft.Extensions` packages of the 10.0 band, none of them `Microsoft.Extensions.Telemetry.Abstractions`
(nuget.org, read 2026-12-12). `build/NCode.Jose.Boundary.targets` doesn't allow it. Project-template
[ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md) decision 1 has
every outbound call use a named or typed client from the factory, and identity's guarded client is a named one
([identity ADR-1315](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1315-calls-to-caller-supplied-urls-share-one-guarded-bounded-client-and-one-single-flight-helper.md)).
An `HttpClient` a caller supplies brings a handler the library can neither see nor configure, with a 100-second
default timeout.

## Decision

**Fetching a JWK Set and reading an authorization server's metadata are one capability, shipped as the opt-in pair
`NCode.Jose.Discovery.Abstractions` and `NCode.Jose.Discovery`, and every fetch goes through a named client of
`IHttpClientFactory` that the package registers and configures.**

1. **The pair.** `NCode.Jose.Discovery.Abstractions` holds `IJsonWebKeySetSource` (the keys of one JWK Set address),
   `IProviderMetadataSource` (one issuer's metadata), the typed document `ProviderMetadata`, the options classes,
   `DiscoveryException`, `DiscoveryFailureCodes` and the marker `DiscoveryLibrary`; `NCode.Jose.Discovery` implements
   them. Both have the root namespace `NCode.Jose.Discovery`
   ([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
   decision 5).
2. **An extension of JOSE's builder.** `AddDiscoveryLibrary()` extends `IServiceBuilder<JoseLibrary>` and returns
   `IServiceBuilder<DiscoveryLibrary>`, as `AddCoseLibrary()` does (ADR-1538 decision 3,
   [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)),
   because importing a key takes the catalogs `AddJoseLibrary()` registers.
3. **References.** `NCode.Jose.Discovery` references `NCode.Jose.Discovery.Abstractions`, `NCode.Jose.Abstractions`,
   `NCode.Jwk`, `NCode.Jose.Json`, `NCode.Secrets.Abstractions`, `NCode.Jwt.Abstractions`, `NCode.Cwt.Abstractions` for
   a CWT binding, and allowed packages, never another implementation (ADR-1557 decision 2);
   `NCode.Jose.Discovery.Abstractions` references no HTTP package.
4. **The validator's binding.** Extension members on `JwtValidationParameters`, in `NCode.Jose.Discovery`, set
   `ResolveValidationKeysAsync` to a key set source or to an issuer key resolver
   ([ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md)
   decision 6); a CWT binding, when needed, goes beside them over `NCode.Cwt.Abstractions`.
5. **Named clients.** `AddDiscoveryLibrary()` registers two named clients with `AddHttpClient`,
   `NCode.Jose.Discovery` and `NCode.Jose.Discovery.PrivateNetwork`, configured as
   [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)
   says, and every fetch creates its client with `IHttpClientFactory.CreateClient`. No member takes an `HttpClient` or
   an `HttpMessageHandler`. A test, or a host behind an egress proxy, replaces a named client's primary handler in code
   with `ConfigurePrimaryHttpMessageHandler`, and then owns ADR-1615's policy.
6. **Allowed packages.** `Microsoft.Extensions.Http` and `Polly.Core` join the allowed list of
   `build/NCode.Jose.Boundary.targets` with `Project` metadata naming `NCode.Jose.Discovery` alone (ADR-1549 decision
   6), and `Directory.Packages.props` pins `Microsoft.Extensions.Http` on the target framework's band (ADR-1559
   decision 3), in the story that adds the projects (#123).
7. **Nothing else gains HTTP.** `NCode.Jwk`, `NCode.Jwt` and every `.Abstractions` package reference no HTTP package,
   so a consumer that validates with keys it holds takes none.

## Options considered

- **(a) Inside `NCode.Jwt`.** Rejected: every JWT consumer takes the HTTP packages, the CWT validator could use it only
  by referencing JWT's implementation (ADR-1557 decision 2), and metadata discovery isn't JWT's.
- **(b) Inside `NCode.Jwk`.** Rejected: ADR-1119 keeps it free of dependency injection, and importing a key takes the
  projection catalog, which a foundation package can't reference.
- **(c) Two pairs, one for key sets and one for metadata.** Rejected: metadata resolves its keys through the key set
  source and both share the transport, cache and failures, so a second pair adds packages no consumer takes alone.
- **(d) An `HttpClient` the caller supplies.** Rejected: the library can't set its handler's address floor, redirects
  or timeout, and project-template ADR-0145 decision 1 names the factory.
- **(e) A client the package builds outside dependency injection.** Rejected: no test or host can replace its
  transport, and a long-lived handler keeps stale DNS answers, which the factory's handler rotation avoids.
- **(f) One pair over named clients of `IHttpClientFactory`.** Chosen.

## Consequences

- A consumer that validates with keys it holds takes no HTTP package; one that fetches takes `NCode.Jose.Discovery` and
  with it `Microsoft.Extensions.Http` and `Polly.Core`.
- The stories add the package's guide and API map entries.
- Smell: an `HttpClient` or `HttpMessageHandler` parameter on a public member, an HTTP package referenced by
  `NCode.Jwk`, `NCode.Jwt` or an `.Abstractions` package, or a fetch that bypasses the named clients.

## References

- [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md): A
  DI-free JWK package models keys, sets and thumbprints, and key types register their rules
  — `NCode.Jwk` is free of dependency injection
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — package names and builders
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the allowed-package check
- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — marker builders
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — the abstractions and implementation pair
- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — outbound HTTP calls and the runtime band
- [ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  The key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's
  — the key model and the projection catalogs
- [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  — the transport policy
- [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one requested
  — metadata discovery
- [project-template ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md)
  — outbound calls use the factory
- [identity ADR-1315](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1315-calls-to-caller-supplied-urls-share-one-guarded-bounded-client-and-one-single-flight-helper.md)
  — identity's guarded client
- `src/NCode.Jwt.Abstractions/Validation/JwtValidationDelegates.cs`, `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs`,
  `build/NCode.Jose.Boundary.targets`
- The nuget.org package page of `Microsoft.Extensions.Http`
- [#122](https://github.com/NCodeGroup/Jose/issues/122) (this decision)
