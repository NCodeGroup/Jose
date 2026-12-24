# 1592. The key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's

- **Status:** Accepted (amended by 1610, 1714)
- **Date:** 2026-12-10
- **Deciders:** NCode Group
- **Supersedes:** 1562
- **Amends:** 1068, 1118, 1119, 1389, 1390, 1538, 1560, 1561, 1569, 1573, 1580, 1584, 1585

## Context

The key model is `SecretKey` and its families, the key type catalog
([ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)),
key material held encrypted in memory
([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)),
key collections, and the remote-key contracts with one provider package per key management service
([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md),
[ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md)). It is
the pair `NCode.Jose.Secrets.Abstractions` and `NCode.Jose.Secrets` and the packages `NCode.Jose.Secrets.AwsKms`,
`.AzureKeyVault` and `.GoogleCloudKms`
([ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md)).

A key that signs, decrypts, wraps or agrees keys serves any format and protocol, so the key model is a capability that
cuts across products. NCodeGroup/identity uses it outside JOSE: its secrets management, its key wrappers under a root
key and the master key that protects its Data Protection ring build on `NCode.Jose.Secrets.Abstractions` (identity
ADR-1539, ADR-1542, ADR-1247). Envelope encryption, data signing and an ASP.NET Data Protection package would build on
it in the same way; NCodeGroup/planning holds no epic for one (read 2026-12-10).

The forces, read at `origin/main` `bc3b442` and NCodeGroup/identity `cfaa477b7` on 2026-12-10:

- **The key model's tie to JOSE is a key's JSON Web Key form.** No key-model package references JWS, JWE or JWT, and
  the provider packages reference nothing of JWK or JSON. The contracts reference `NCode.Jwk` in five files:
  `ExportedPublicKey.Jwk`, `ISecretKeyTypeDescriptor.JwkKeyType`, `ISecretKeyTypeCatalog.TryGetByJwkKeyType`, the
  extension members `ContainsPrivateKeyMaterial` and `TryCreateJsonWebKey`
  ([ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md),
  [ADR-1585](1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md)),
  and `SecretKeyUses`, whose values are the JWK `use` values. The implementation references `NCode.Jwk` and
  `NCode.Jose.Json` in seven key-type files, to import a JWK (`SecretKeyImportFormats.Jwk`, ADR-1560 decision 7) and to
  export one, and it takes only `TryGetPropertyValue` from `NCode.Jose.Json`. Stored key material is PKCS#8, SPKI,
  X.509 or raw bytes (`SecretEncodings`), never JSON.
- **The key model's identifiers come from the IANA JOSE registries.** `KeyMetadata.Algorithm`, `AkpSecretKey`, every
  remote-key row and every `IRemoteSecretKey` call carry a JOSE `alg` value, and a curve is named by its JWK `crv`.
  They are strings, which tie no package to another. A COSE algorithm reaches a key through the JOSE algorithm it maps
  to.
- **COSE and CWT belong to JOSE's family.** `NCode.Cose` and `NCode.Cose.Abstractions` reference
  `NCode.Jose.Abstractions`, `AddCoseLibrary()` extends `IServiceBuilder<JoseLibrary>`, and `DefaultCoseKeyConverter`
  reads and writes a COSE_Key through a key's JSON Web Key form. Every package that needs that form, `NCode.Jose` (for
  ECDH-ES and DPoP), `NCode.Cose` and `NCode.Jose.EdDsa`, registers under `AddJoseLibrary()`, which extends
  `IServiceBuilder<SecretsLibrary>`.
- **`NCode.Jwk` and `NCode.Jose.Json` are JOSE's.** JWK is RFC 7517, and `NCode.Jose.Json` holds the JWT claim value
  model ([ADR-1122](1122-jwt-claim-values-map-to-and-from-json-by-their-declared-type-alone.md),
  [ADR-1566](1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md)).
  `NCode.Jwk` takes `TryGetPropertyValue` from it, in three calls.
- **Changes cross the boundary.** Of the 13 merged pull requests that changed the key model's source, 7 changed another
  package of the product as well, and 3 of them changed behavior on both sides:
  [#32](https://github.com/NCodeGroup/Jose/issues/32), [#34](https://github.com/NCodeGroup/Jose/issues/34) and
  [#78](https://github.com/NCodeGroup/Jose/pull/78).
- **One repository is one release line.** One `version.json` versions every package of a repository, and
  `tag-release.yml`, `publish.yml` and the changelog publish one release line per repository; the project template owns
  the scripts behind them. NCodeGroup/identity pins all 19 packages of NCode.Jose to one release (identity ADR-1545). It
  names the key model's namespaces in 280 files and its JSON Web Key members in 38 call sites across 12 files, all of
  them JWKS, client-key import, DPoP or tenant-transfer code.
- **Names.** NCode's libraries are `NCode.<Name>`, each in a repository named without `NCode.`
  ([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)).
  nuget.org lists no `NCode.Secrets`, `NCode.Secrets.Abstractions` or `NCode.Keys` package (read 2026-12-10). The
  configuration sections (`SecretProtection:RemoteKeyProviders:<Vendor>`), stored encodings and key type names name no
  package or namespace.
- NCode.Jose is pre-release (project-template ADR-0015): a breaking change needs no shim, and NCodeGroup/identity takes
  each change with the release that carries it.

## Decision

**The key model is the product NCode.Secrets, in the public repository NCodeGroup/Secrets: a format-neutral
`.Abstractions` and implementation pair and its provider packages, which reference no package of NCode.Jose. A key's
JSON Web Key form belongs to NCode.Jose, behind a seam that `NCode.Jose.Abstractions` declares and `NCode.Jose`
implements.**

1. **Packages and namespaces.** `NCode.Secrets.Abstractions` holds the contracts and `NCode.Secrets` implements them;
   `NCode.Secrets.AwsKms`, `NCode.Secrets.AzureKeyVault` and `NCode.Secrets.GoogleCloudKms` are the provider packages.
   The root namespace is `NCode.Secrets`, with `NCode.Secrets.Keys`, `.KeyTypes`, `.KeyMaterial`, `.Collections` and
   `.RemoteKeys`, and each provider's root is its package ID. Types and registration methods keep their names:
   `SecretKey`, `SecretsLibrary`, `AddSecretsLibrary()`, `IRemoteKeyProvider`. ADR-1562's decisions hold for this pair,
   apart from what decision 3 removes from it.
2. **Direction.** NCode.Secrets references the BCL, `Microsoft.Extensions.*` abstractions and NCode's foundation
   libraries (`NCode.Buffers`, `NCode.LiveCollections`, `NCode.Registration`). It references no `NCode.Jose.*`,
   `NCode.Jwk`, `NCode.Jwt`, `NCode.Cose` or `NCode.Cwt` package and declares no `System.Text.Json` type in its public
   API. NCode.Jose's packages reference `NCode.Secrets.Abstractions` as a package; nothing references the other way.
3. **The key model has no JSON Web Key form.** `ExportedPublicKey` carries a key's SPKI and its PEM; a key type
   descriptor declares no JWK key type; the catalog finds a descriptor by key type alone; and a public key is imported
   from PEM or a certificate, never from a JWK. `SecretKeyUses` keeps `sig` and `enc` as constants of its own, equal to
   the JWK `use` values. Algorithm and curve identifiers stay open strings drawn from the IANA JOSE registries
   ([ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)).
4. **The JSON Web Key seam is NCode.Jose's.** `NCode.Jose.Abstractions` holds, in `JsonWebKeys/` (namespace
   `NCode.Jose.JsonWebKeys`), a key type's JSON Web Key projection and its catalog. A projection names its secret key
   type and its `JsonWebKeyTypeDescriptor`, exports a key's public half as a `JsonWebKey` carrying its `kid`, `use` and
   `alg`, and imports a public JWK by reading it into the SPKI, or the leaf certificate of its `x5c`, that the key
   model imports. The catalog finds a projection by secret key type or by `kty`, and holds the
   `ContainsPrivateKeyMaterial` and `TryCreateJsonWebKey` members, with the behavior ADR-1584 and ADR-1585 define.
   `NCode.Jose` implements the seam. `AddJoseLibrary()` registers the projections of the key types NCode.Secrets
   ships, and `AddEdDsa()` registers OKP's. ADR-1119 decisions 5 and 9 hold for the projections and their catalog.
   `NCode.Jwk` stays DI-free and knows no key
   ([ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)
   decision 1).
5. **JOSE's packages stay in NCode.Jose.** `NCode.Jwk`, `NCode.Jose.Json` and `NCode.Jose.Time` keep their names and
   their repository, and so do COSE, CWT, EdDSA and secp256k1.
6. **Release lines.** NCode.Secrets has its own `version.json`, changelog and release line. Its versions start at
   0.1.0, and its own `publish.yml` publishes it through nuget.org trusted publishing
   ([ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md),
   [ADR-1550](1550-every-package-of-the-product-is-published-by-publish-yml-through-nuget-org-trusted-publishing.md)).
   NCode.Jose takes NCode.Secrets as a central package version. A change that needs both products lands in NCode.Secrets
   first, which releases it, and NCode.Jose then takes that release in one pull request.
7. **Records.** A record that decides only the key model's code, such as ADR-1540 and ADR-1560, goes to
   NCodeGroup/Secrets and keeps its number, as
   [NCodeGroup/identity ADR-1546](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1546-a-record-that-decides-only-ncode-joses-code-moves-with-it-and-keeps-its-number.md)
   carried this product's. A record that decides both products stays here, and NCodeGroup/Secrets cites it. The product
   rules both follow, such as [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md),
   [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
   and [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md),
   are copies of NCodeGroup/Secrets' own, as ADR-1549 carries NCodeGroup/identity's.

This record amends ADR-1538 decisions 3 and 4 (the key model and its providers are not packages of NCode.Jose),
ADR-1560 decisions 1 and 7 (a descriptor declares no JWK key type, and `jwk` is no import format of the key model),
ADR-1569 decision 1 (the provider packages' names), ADR-1119 decisions 5 and 9, ADR-1068 decisions 5 and 6,
ADR-1118 decision 2, ADR-1389 decision 8 and ADR-1390 decision 6 (a descriptor neither publishes nor parses a key's
JSON Web Key, its projection does), ADR-1580 decision 4 (a projection reads the proof's `jwk` and the descriptor
imports what it returns), ADR-1561 decision 4 (a descriptor exports any elliptic-curve key's SubjectPublicKeyInfo and
PEM, and only the elliptic-curve projection omits a curve the catalog does not hold), ADR-1573 decisions 6 and 7 (the
projection catalog resolves a key type for the screen, and a key's JSON Web Key form is NCode.Jose's, not the key
model's), and ADR-1584 and ADR-1585 (their members belong to the projection catalog).

## Options considered

| Force | (a) Keep it in NCode.Jose | (b) Extract it with `NCode.Jwk` and `NCode.Jose.Json` | (c) Extract a format-neutral key model, JWK behind a Jose-side seam (chosen) | (d) A separate product in this repository |
| --- | --- | --- | --- | --- |
| Packages and namespaces | `NCode.Jose.Secrets.*`, root `NCode.Jose.Secrets` | `NCode.Secrets.*`, plus `NCode.Jwk` and `NCode.Jose.Json` under a name outside JOSE or a `Jose` name in a product that isn't JOSE | `NCode.Secrets.*`, root `NCode.Secrets`; the seam in `NCode.Jose.JsonWebKeys` | `NCode.Secrets.*`, root `NCode.Secrets` |
| Dependency direction | Key model → `NCode.Jwk` → `NCode.Jose.Json` | Jose, JWT, DPoP and COSE → the key product for JWK and claim JSON | Jose → key model; the key model → NCode foundation libraries only | As (c) |
| JWK and JSON types | In the key model's contracts | In the key product | In NCode.Jose | In NCode.Jose |
| Closure of a consumer outside JOSE | Key model, `NCode.Jwk`, `NCode.Jose.Json`, under `Jose` names | Key model, JWK and claim JSON | Key model only | Key model only |
| Release coupling | None: one release, one pull request | Every JWK or claim-JSON change in JOSE waits on a key-product release | A change that needs both waits on a key-model release; after the seam, a JWK change such as #34 lands in NCode.Jose alone | None within the repository, but two release lines share one `version.json`, changelog, tag namespace and `publish.yml`, which the template's scripts don't support |
| NCodeGroup/identity | No change | Moves to the key product's IDs and to JWK under it | Moves once, in one pull request, at the NCode.Jose release that takes NCode.Secrets | As (c) |
| Cost | None | A repository, and a name outside JOSE for JOSE's own JSON package | The seam (about 12 files in the key model, 4 in JOSE and COSE), a repository, the move, identity's 12 files of JWK calls and 280 files of namespaces | The seam, decision 1's names and two products' release tooling against template-owned files |
| Lock-in | The key model's API carries JWK; a later extraction redesigns it | The key product owns JOSE's JWK | Two release lines; a key type is two registrations for JOSE | Template-owned scripts diverge, or the product shares Jose's releases and stays a product in name only |

- **(a) Keep it in NCode.Jose.** Rejected: the key model is a capability that cuts across products, and its contracts
  expose `JsonWebKey`, `JsonWebKeyTypeDescriptor` and `System.Text.Json`. A consumer outside JOSE, such as
  NCodeGroup/identity's secrets management, takes JOSE's JWK and JSON packages and `Jose` names with it. Its strength,
  one release with atomic changes, is the coupling (c)'s seam reduces.
- **(b) Extract it with `NCode.Jwk` and `NCode.Jose.Json`.** Rejected: it moves JOSE's own specification (RFC 7517)
  and the JWT claim value model out of JOSE. A consumer outside JOSE still takes them, and NCode.Jose waits on another
  product's release for every JWK change.
- **(c) Extract a format-neutral key model, with the JWK form behind a Jose-side seam.** Chosen: the key model's
  closure holds nothing of JOSE, the dependency runs one way, and every package that needs the JWK form already
  references `NCode.Jose.Abstractions` and registers under `AddJoseLibrary()`, so the seam adds no package and no
  reference. The seam becomes a package of its own only if a consumer outside NCode.Jose needs the JWK form without
  JOSE's algorithms. `NCode.Jwk` doesn't hold it: a JWKS reader needs no key model, and ADR-1119 keeps the package
  DI-free.
- **(d) A separate product in this repository.** Rejected: two release lines in one repository need a second
  `version.json`, changelog and tag namespace, which `tag-release.yml`, `publish.yml` and the template's
  `Publish-Release.ps1` and `Get-PlanState.ps1` don't support. A family that shares NCode.Jose's release line instead
  gets (c)'s names without a product of its own.

## Consequences

- A package outside JOSE takes `NCode.Secrets.Abstractions` and gets the key model alone, with its encrypted key
  material, remote keys and providers.
- **A key type is two registrations for JOSE.** A descriptor registers the key type, and a projection registers its JWK
  form. `AddJoseLibrary()` checks at startup that every registered key type that supports public export has a
  projection, and fails the host when one is missing. A package that adds a key type for JOSE, such as
  `NCode.Jose.EdDsa`, registers both.
- **A change that needs both products costs two pull requests and a release.** 3 of the 13 key-model pull requests
  needed both sides; the seam keeps JWK changes in NCode.Jose alone. NCode.Jose takes each NCode.Secrets release
  through a Dependabot pull request, or in the pull request that needs it.
- NCodeGroup/identity pins two release lines, NCode.Jose's and NCode.Secrets'. It records that, and amends its ADR-1539
  and ADR-1542, in a record of its own.
- **The work's stories, in order**, each blocked by the one before unless stated:
  1. *NCodeGroup/Jose, Story*: give a key's JSON Web Key form the seam of decision 4, and take every JWK and JSON
     reference out of `NCode.Jose.Secrets.Abstractions` and `NCode.Jose.Secrets` (decision 3), with the startup check.
     Accepted when neither project references `NCode.Jwk` or `NCode.Jose.Json`, a build guard fails one that does,
     and the JWK, DPoP, ECDH-ES and COSE_Key tests pass unchanged. Its pull request sets this record `Accepted`, ADR-1562
     `Superseded by 1592`, and the amended records' status lines and index rows. It ships in an NCode.Jose release.
  2. *NCodeGroup/planning, Task*: create NCodeGroup/Secrets from the project template, with its rulesets, NCode Review,
     the `nuget` environment and the nuget.org trusted publishing policy for the `NCode.Secrets` IDs. Not blocked.
  3. *NCodeGroup/Secrets, Story*: bring the key model's packages, tests and benchmarks from NCode.Jose's release tag of
     story 1, under decision 1's names, as [ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md)
     brought this product's code, with the records of decision 7 and the copies of the product's guards. Release
     0.1.0. Blocked by stories 1 and 2.
  4. *NCodeGroup/Jose, Story*: take the NCode.Secrets packages, remove the key model's projects and tests from the
     solution, and update the readmes, site pages, API map and records that name them. Release it.
  5. *NCodeGroup/identity, Story*: take story 4's NCode.Jose release and NCode.Secrets together in one pull request: the
     package versions, the `NCode.Secrets` namespaces, the 12 files of JWK calls through the seam, and its record of
     the change. The pull request holds no package of both IDs, so no build sees two `SecretKey` types. Hosts need no
     configuration or data change.
  6. *NCodeGroup/Jose, Task*: deprecate the `NCode.Jose.Secrets.*` package IDs on nuget.org, naming the matching
     `NCode.Secrets.*` package as the alternate.
- A documentation site for NCode.Secrets is outside these stories; jose.ncode.io's key guides link its packages.
- **Signs it was right:** a package outside JOSE references `NCode.Secrets.Abstractions` with no `NCode.Jose.*` or
  `NCode.Jwk` in its closure, and fewer than the 3 in 13 key-model changes that Context counts need NCode.Jose in the
  same release.
- **Smells:** an `NCode.Secrets` package that references an `NCode.Jose.*`, `NCode.Jwk` or `System.Text.Json` type in
  its API; a key type registered for JOSE without a projection; key-model changes that keep needing NCode.Jose in
  lockstep, which reopens (a).

## References

- [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md) — the key
  model in NCode.Jose (superseded)
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product's names (amended)
- [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md),
  [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md),
  [ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md),
  [ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md),
  [ADR-1585](1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md)
  — amended
- [NCodeGroup/identity ADR-1539](https://github.com/NCodeGroup/identity/blob/v0.12.0/docs/decisions/1539-secrets-management-is-ncode-identity-secrets-abstractions-over-the-ncode-jose-key-model-and-no-package-of-the-product-references-it.md)
  — identity's secrets management over the key model
- `src/NCode.Jose.Secrets.Abstractions/KeyTypes/ISecretKeyTypeDescriptor.cs` — the JWK key type on a descriptor
- `src/NCode.Jose.Secrets.Abstractions/KeyMaterial/ExportedPublicKey.cs` — the exported JWK
- `src/NCode.Cose/Keys/DefaultCoseKeyConverter.cs` — a COSE_Key through the JWK form
- `src/NCode.Cose/DefaultRegistration.cs` — `AddCoseLibrary()` on `IServiceBuilder<JoseLibrary>`
