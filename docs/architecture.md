# Architecture

How NCode.Jose is built. [assurance-case.md](assurance-case.md) explains why the design meets its security
requirements.

## Components

The product is eighteen packages under `src/`, each with its tests under `tests/`:

| Component | Role |
|---|---|
| `NCode.Jwk` | JSON Web Keys, key sets and thumbprints, with no dependency injection ([ADR-1119](decisions/1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)). |
| `NCode.Jose.Abstractions`, `NCode.Jose` | The JOSE library: the algorithm model and its collection, JWS signing and JWE encryption in the compact serialization, DPoP proofs, and each key type's JSON Web Key projection ([ADR-1389](decisions/1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md), [ADR-1282](decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md), [ADR-1592](decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)). |
| `NCode.Jose.EdDsa`, `NCode.Jose.Secp256k1` | Opt-in algorithms: EdDSA and X25519 and X448 key agreement, clean-room, and `ES256K` over secp256k1 ([ADR-1390](decisions/1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md), [ADR-1392](decisions/1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md)). |
| `NCode.Jwt.Abstractions`, `NCode.Jwt`, `NCode.Jwt.SdJwt` | JWT issuance and validation under the caller's stated policy, and opt-in SD-JWT ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md), [ADR-1405](decisions/1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md)). |
| `NCode.Jose.Discovery.Abstractions`, `NCode.Jose.Discovery` | Opt-in remote JSON Web Key Sets and provider metadata: a source fetches a `jwks_uri` through a named `IHttpClientFactory` client that follows no redirect, reaches only vetted addresses and is bounded by a Polly.Core pipeline and a size limit, caches its public keys and resolves the JWT validator's keys; a provider metadata source reads an issuer's OAuth 2.0 or OpenID Connect metadata, used only when its `issuer` is the configured one, and resolves a token's keys from the `jwks_uri` of the issuer its `iss` names ([ADR-1614](decisions/1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md), [ADR-1615](decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md), [ADR-1616](decisions/1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md), [ADR-1618](decisions/1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md)). |
| `NCode.Jose.DPoP.Http` | Opt-in DPoP for `HttpClient`: a delegating handler, added with `AddDPoPProofs`, puts a fresh proof from the proof service in each request's `DPoP` header, keeps the last `DPoP-Nonce` per client and origin, and retries a request once for `use_dpop_nonce` when its body can be sent again ([ADR-1633](decisions/1633-dpop-proofs-are-added-to-httpclient-requests-by-a-handler-of-the-opt-in-package-ncode-jose-dpop-http-which-retries-once-for-a-nonce.md)). |
| `NCode.Cose.Abstractions`, `NCode.Cose`, `NCode.Cwt.Abstractions`, `NCode.Cwt` | Opt-in COSE messages over `System.Formats.Cbor`, and CWTs validated fail-closed ([ADR-1409](decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md), [ADR-1410](decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md)). |
| `NCode.Jwt.AspNetCore` | Opt-in ASP.NET Core support and the only package with a framework reference: the `Bearer` scheme reads a JWT from the `Authorization` header alone, validates it with `IJwtValidator` under a policy the host must state, challenges a failed token with `invalid_token` alone, and can take its keys from an authority's provider metadata, answering an outage of the authority with 503; `MapJsonWebKeySet` publishes the public halves of the host's unexpired keys as a JWK Set with a `max-age` and an `ETag` ([ADR-1621](decisions/1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md), [ADR-1622](decisions/1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md), [ADR-1624](decisions/1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md), [ADR-1625](decisions/1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md)). |
| `NCode.Secrets.Abstractions`, from [NCodeGroup/Secrets](https://github.com/NCodeGroup/Secrets) | The key model, a product of its own that every package holding a key references as a package: keys and their collections, providers and factories, private material encrypted in memory, and remote keys ([ADR-1592](decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)). |
| `NCode.Jose.Json`, `NCode.Jose.Time` | The JSON value model and its strict readers, and the whole-second time helpers ([ADR-1566](decisions/1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md)). |
| `analyzers/NCode.Jose.Analyzers` | The build's own analyzer rules, which every project loads and no package ships ([ADR-1549](decisions/1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)). |
| `benchmarks/NCode.Jose.EdDsa.Benchmarks` | The EdDSA primitives' benchmarks, which the build compiles and nothing runs ([ADR-1556](decisions/1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)). |

Each capability is an `.Abstractions` and implementation pair, and an implementation depends only on abstractions ([ADR-1557](decisions/1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)). A library's `Add…Library()` returns an NCode.Registration marker builder ([ADR-1553](decisions/1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)).

## Design Rules

- Decisions the design rests on are recorded in [decisions/](decisions/README.md).
- Warnings are errors ([ADR-0100](decisions/project-template/0100-warnings-are-errors-in-every-project.md)), and
  disallowed APIs are banned at build time
  ([ADR-0102](decisions/project-template/0102-disallowed-apis-are-banned-at-build-time.md)).
- The public API is tracked and evolves compatibly
  ([ADR-0131](decisions/project-template/0131-public-api-is-tracked-and-evolves-compatibly.md)), and each package is
  validated against the last published package
  ([ADR-0147](decisions/project-template/0147-packages-are-validated-against-the-last-published-package.md)).
- The build runs the repository's analyzers, bans the lenient encodings, the bare buffer sources and, in the packages, the throwing Unix-time factories, and checks each package's dependencies against an allowed list ([ADR-1549](decisions/1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)); it keeps the .NET release's packages on the target framework's band, keeps every consumer's logging generator and lets only `src/` pack ([ADR-1559](decisions/1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)), each package with a readme and a description of its own ([ADR-1589](decisions/1589-every-package-carries-a-description-of-its-own-and-the-packing-folder-guard-refuses-one-without.md)). `./build/Test-BuildGuards.ps1` proves each guard.

## Build and Release

CI runs the project's commands on every pull request
(`.github/workflows/ci.yml`). Releases are tagged and published as
[ADR-0016](decisions/project-template/0016-releases-are-tagged-and-published-when-their-pull-request-merges.md)
records. `publish.yml` tests and packs the tagged commit, pushes to nuget.org through trusted publishing from the
`nuget` environment, which takes release tags only, and calls `release-provenance.yml` and `raise-baseline.yml`
([ADR-0137](decisions/project-template/0137-the-release-workflow-starts-package-publishing.md),
[ADR-0151](decisions/project-template/0151-release-follow-ups-are-jobs-publish-calls.md)).
