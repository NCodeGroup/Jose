# Architecture Decision Records

How NCode.Jose records its decisions: one short Markdown file per decision, kept in this folder and changed in
the same pull request as the code it explains.

## When to Write One

Write a record for a non-obvious choice that someone would otherwise question again: a design with real alternatives,
a trade-off that looks wrong without its reasons, or a departure from the project template. The conventions themselves
go in `AGENTS.md` or the instruction files it lists; a record explains why a convention is what it is.
`/analyze-decision` compares the options and writes one, in a worktree of its own, where it lands with the plan that
builds it. Work bigger than one plan starts as a design document in `docs/designs/`, from
[its template](../designs/_template.md), and each of its decisions becomes a record here when its phase lands.

## How to Write One

- Copy [0000-template.md](0000-template.md) to `NNNN-kebab-case-title.md`, starting from `1000`. Numbers below 1000
  are the project template's, in [project-template/](project-template/README.md), so an ADR number names one record
  across both folders. `.template/Test-AdrIndex.ps1` fails a new record numbered below 1000; records the project
  already had keep their numbers.
- Records that
  [NCodeGroup/identity ADR-1546](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1546-a-record-that-decides-only-ncode-joses-code-moves-with-it-and-keeps-its-number.md)
  moves here keep their numbers, all 1540 or below; this repository's own records take numbers from 1547
  ([ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md)).
- Take a number no one else holds. Fetch first, then take the next number above both the highest record numbered 1000
  or more on `origin/<default branch>` and any record an open branch, pull request or worktree is writing. A number
  is claimed when its pull request lands, not when its plan is written, so two plans that run side by side can take
  the same one. Check again after rebasing or merging the default branch, and when the number was taken meanwhile,
  move the record to the next free number in one commit: rename its file, and change its title, its index row and
  every link to it and `ADR-<n>` citation of it that the branch adds, code comments and `changelog.d/` entry files
  included, as the Decision Number Step that `/ship-plan` adds does. A citation of the default branch's record with
  that number stays as it is. Two records never share a number; `.template/Test-AdrIndex.ps1` fails when they do.
  The number is also above the highest record numbered 1000 or more in NCodeGroup/Secrets, which
  `gh api repos/NCodeGroup/Secrets/contents/docs/decisions` lists: a record that moves there keeps its number
  ([ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)
  decision 7), so no number names two records across the repositories. `.template/Test-AdrIndex.ps1` reads this
  repository alone and doesn't catch such a clash.
- ADR-1654 and ADR-1655 are the one exception: each names a record here and another in NCodeGroup/Secrets. Each
  repository keeps its own, so a bare `ADR-1654` or `ADR-1655` here, and every link here to either, names this
  repository's record, and a mention of Secrets' cites it as `NCodeGroup/Secrets ADR-1654` or
  `NCodeGroup/Secrets ADR-1655`. Neither is renumbered: an accepted record's text changes only in its status line,
  and a new number would break every link to its file.
- Add the record to the index below, in the same change.

## Statuses

- `Proposed`: the decision is open.
- `Accepted`: the decision holds.
- `Deprecated`: the decision no longer applies, and nothing replaces it.
- `Superseded by NNNN`: a later record replaces it whole.
- `Moved to <owner/repo>`: the decision governs only code another repository holds, and that repository's copy of the
  record, under the same number, carries it on; the file here keeps its text, and its status line links the copy
  ([ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)
  decision 7).

Never rewrite the decision of an accepted record; fixing a typo or a broken link is fine. A changed decision is a new
record, and the old record's status and index row say so. When the new record changes only part of the old one, the old
one stays `Accepted` with a note, "Accepted (amended by NNNN)", and the new one's index row says "(amends NNNN)". A
record amended again keeps each number in its note, in ascending order, such as "Accepted (amended by 0012 and 0015)",
and an index row whose record both amends one and is amended holds both notes, the amends first. The old record's text
is not edited beyond its status line. A record that one record replaces while another changes the rules it held, in the
same change, names both on its status line and index row, "Superseded by NNNN and MMMM", and drops its "(amended by
NNNN)" note: an earlier amendment stays recorded in the amending record's `Amends:` line and its index row.

A record that only a plan's branch holds, not yet on the default branch, is edited in place, its title included, and
its index row follows; the rule above, that an accepted record's decision is never rewritten, applies once the
record reaches the default branch.

## What a Record Is

A record is a decision the project made, not an authority. Where an external standard or current security practice
governs, it wins: a record that conflicts with one is superseded to align with it, never cited to justify the
deviation.

## Writing Rules

- Write every section in the present tense, so it reads the same a year later: what is, and why. Avoid words that
  date it, such as "now", "new", "currently", "previously", "originally", "we decided to change" or "the first
  version"; the history belongs in the commit log and in the records a record supersedes.
- Give a volatile fact (a price, a quota, a limit, a supported version) its source and the date it was read, and mark
  an estimate as an estimate.
- Name a specification at the version its URL serves on the day it is read, such as "incorporating errata set N" with
  its publication date, and give the day it was read.
- A record that decides a member the code lacks says the code adds it, such as "the client assertion profile adds
  `ClientAuthenticationJwt` to `JoseTokenTypes`", never that the code has or holds it.
- Name a pinned tool, package, action or template version by the file that pins it, such as a workflow or
  `.copier-answers.yml`, never by its version number, so a routine pin bump leaves the record true.
- Keep a record short, and link to the code, issues and records it depends on rather than restating them.
- An issue a record's References link says what the issue is or asked for, such as `(this decision)` or a few words
  naming it, never a workflow note such as `(the plan whose follow-up this is)`.
- Each entry of a record's References is cited in its body where it applies, such as a link in the decision that rests
  on it, or it is dropped: a reader of the body can then tell which claim each reference supports.
- Wrap prose at 120 columns, in this README and in each record, so a plan step that adds a paragraph or a bullet here
  wraps it, and a bullet's later lines start two spaces in. A line runs longer only where it can't break: a line that
  holds a link, a table row, a heading, or a code span too long for the room left on its line.

## The Template's Decisions

The project template's own decisions are in [project-template/](project-template/README.md). Template updates replace
that folder. To decide otherwise, write a record here that says "Supersedes: project-template ADR-NNNN" and list the
override in `AGENTS.md`.

## Index

One row per record of NCode.Jose's own, numbered from 1000; an empty table means it has none. The template's
records are indexed in [project-template/](project-template/README.md).

| ADR | Decision | Status |
| --- | --- | --- |
| [ADR-1068](1068-elliptic-curves-are-one-extensible-catalog-and-an-imported-point-is-checked-against-its-curve.md) | Elliptic curves are one extensible catalog, and an imported point is checked against its curve | Accepted (amended by 1592) |
| [ADR-1118](1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md) | ML-DSA post-quantum signatures ship in the core libraries over the BCL MLDsa type | Accepted (amended by 1590, 1592) |
| [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md) | A DI-free JWK package models keys, sets and thumbprints, and key types register their rules | Accepted (amended by 1571, 1573, 1592) |
| [ADR-1122](1122-jwt-claim-values-map-to-and-from-json-by-their-declared-type-alone.md) | JWT claim values map to and from JSON by their declared type alone | Accepted |
| [ADR-1126](1126-the-ecdh-es-concat-kdf-digest-is-sha-256-and-a-test-oracle-must-conform-to-the-rfc.md) | The ECDH-ES Concat KDF digest is SHA-256, and a test oracle must conform to the RFC | Accepted |
| [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md) | JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy | Accepted (amended by 1697) |
| [ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md) | The JOSE library implements neither none nor RSA1_5, and a failed JWE decryption reveals no cause | Accepted (amended by 1700) |
| [ADR-1389](1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md) | One algorithm name serves every key type and curve it declares, and ECDH-ES agreements are registered | Accepted (amended by 1592, 1700) |
| [ADR-1390](1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md) | The opt-in EdDSA package implements Ed25519, Ed448, X25519 and X448 clean-room over OKP keys | Accepted (amended by 1592, 1704, 1705) |
| [ADR-1392](1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md) | ECDSA and EdDSA algorithms are fully specified and bound to their curve, and ES256K is opt-in | Accepted |
| [ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md) | Selective Disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator | Accepted (amended by 1648) |
| [ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md) | COSE messages are an opt-in package family over System.Formats.Cbor and the family's keys and algorithms | Accepted (amended by 1654, 1655, 1731, 1734, 1735, 1736, 1737, 1740) |
| [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md) | A CWT is validated fail-closed, and its claims are read only after its COSE layer verifies | Accepted (amended by 1670, 1680) |
| [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md) | The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement | Accepted (amended by 1592, 1690) |
| [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md) | A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam | Moved to NCodeGroup/Secrets |
| [ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md) | NCode.Jose's versions start at 0.1.0, above every version nuget.org lists for its packages | Accepted |
| [ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md) | The product's code arrives as a copy of NCodeGroup/identity at a release tag, and its history stays there | Accepted |
| [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md) | The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of its own | Accepted (amended by 1621, 1678) |
| [ADR-1550](1550-every-package-of-the-product-is-published-by-publish-yml-through-nuget-org-trusted-publishing.md) | Every package of the product is published by publish.yml through nuget.org trusted publishing | Accepted |
| [ADR-1551](1551-the-documentation-site-is-narrative-guides-published-to-github-pages-and-served-at-jose-ncode-io.md) | The documentation site is narrative guides, published to GitHub Pages and served at jose.ncode.io | Accepted |
| [ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md) | Behavior is a service or a strategy collection, and the product has no mediator seam | Accepted |
| [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md) | Registration proves every prerequisite at compile time through NCode.Registration's marker builders | Accepted |
| [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) | Vocabularies are open unless provably closed | Accepted |
| [ADR-1555](1555-a-hash-algorithm-is-the-frameworks-hashalgorithmname-and-an-encoding-chosen-by-name-is-a-registered-strategy.md) | A hash algorithm is the framework's HashAlgorithmName, and an encoding chosen by name is a registered strategy | Accepted (amended by 1571) |
| [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) | Primitives are benchmarked in a project the build compiles and nothing runs | Accepted |
| [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md) | Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions | Accepted (amended by 1621) |
| [ADR-1558](1558-the-template-adr-1547-and-adr-1549-hold-identitys-versioning-and-warning-rules-and-no-transitive-package-is-pinned.md) | The template, ADR-1547 and ADR-1549 hold NCodeGroup/identity's versioning and warning rules, and no transitive package is pinned | Accepted |
| [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md) | The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its OpenTelemetry guard | Accepted (amended by 1589, 1687) |
| [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md) | A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding | Moved to NCodeGroup/Secrets |
| [ADR-1561](1561-a-key-is-generated-on-one-named-curve-and-only-a-symmetric-key-is-checked-by-its-type-and-size.md) | A key is generated on one named curve, and only a symmetric key is checked by its type and size | Moved to NCodeGroup/Secrets |
| [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md) | The key model is the package pair NCode.Jose.Secrets.Abstractions and NCode.Jose.Secrets | Superseded by 1592 |
| [ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md) | A NumericDate and a whole number a remote party sends are read strictly through the readers of NCode.Jose.Json | Accepted |
| [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) | A JWT validation failure carries a machine-readable code set where the failure is detected | Accepted |
| [ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md) | Signing and content-key unwrapping are asynchronous from the JOSE algorithm to every caller | Accepted (amended by 1733, 1739) |
| [ADR-1566](1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md) | NCode.Jose.Json holds the JSON value model and its strict readers, and NCode.Jose.Time the whole-second time helpers | Accepted |
| [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md) | Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings | Accepted (amended by 1572, 1573, 1693, 1713) |
| [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) | A remote key provider is described by data and reads, signs and decrypts by key identifier | Moved to NCodeGroup/Secrets |
| [ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md) | Each key management service has a remote-key provider package whose client is its public seam | Moved to NCodeGroup/Secrets |
| [ADR-1570](1570-every-csharp-sample-in-the-readmes-and-on-the-site-is-a-compiled-test-and-the-api-map-is-generated-from-the-packages.md) | Every C# sample in the READMEs and on the site is a compiled test, and the API map is generated from the packages | Accepted (amended by 1591 and 1719) |
| [ADR-1571](1571-a-jwk-thumbprint-refuses-the-hash-names-hashalgorithmnameextensions-refuses.md) | A JWK thumbprint refuses the hash names HashAlgorithmNameExtensions refuses (amends 1119 and 1555) | Accepted |
| [ADR-1572](1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md) | A generated symmetric key is revealed once as base64url text in a Secret that its caller disposes (amends 1567) | Moved to NCodeGroup/Secrets |
| [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) | A JSON Web Key holds only public members, and a key that carries a private member is refused (amends 1119, 1567, 1572) | Accepted (amended by 1583, 1592, 1699) |
| [ADR-1574](1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md) | A remote key provider names the keys it creates under a prefix the host configures (amends 1568) | Moved to NCodeGroup/Secrets |
| [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md) | A remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result checked locally | Moved to NCodeGroup/Secrets |
| [ADR-1576](1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md) | Each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls | Moved to NCodeGroup/Secrets |
| [ADR-1577](1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md) | A remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys recoverably | Moved to NCodeGroup/Secrets |
| [ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md) | One resolver reads every remote key, one prover proves it, and one exception refuses it | Moved to NCodeGroup/Secrets |
| [ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md) | A key signs and encrypts only in its active window, and verifies and decrypts only in its validity window | Moved to NCodeGroup/Secrets |
| [ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md) | DPoP proofs are created and validated by one JOSE service, and their stateful checks stay with the caller | Accepted (amended by 1592, 1627, 1659, 1661) |
| [ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md) | A certificate key carries its issuers' certificates, and one factory method builds it from a whole chain | Moved to NCodeGroup/Secrets |
| [ADR-1582](1582-a-generated-key-returns-its-public-half-beside-it-and-only-material-without-a-secret-is-stored-unencrypted.md) | A generated key returns its public half beside it, and only material without a secret is stored unencrypted | Moved to NCodeGroup/Secrets |
| [ADR-1583](1583-system-text-json-reports-a-refused-json-web-key-or-jwk-set-as-a-jsonexception-that-carries-the-refusal.md) | System.Text.Json reports a refused JSON Web Key or JWK Set as a JsonException that carries the refusal (amends 1573) | Accepted |
| [ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md) | The key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails closed | Accepted (amended by 1592, 1699) |
| [ADR-1585](1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md) | The key type catalog builds a JSON Web Key under its registered key type's rules and reports its descriptor | Accepted (amended by 1592) |
| [ADR-1586](1586-a-jwt-time-claim-is-checked-within-the-clock-skew-and-a-maximum-lifetime-runs-from-the-earliest-asserted-start.md) | A JWT time claim is checked within the clock skew, and a maximum lifetime runs from the earliest asserted start | Accepted (amended by 1587) |
| [ADR-1587](1587-a-clock-skew-widens-a-time-bound-only-as-far-as-datetimeoffsets-range-and-never-wraps-or-throws.md) | A clock skew widens a time bound only as far as DateTimeOffset's range, and never wraps or throws (amends 1579 and 1586) | Accepted |
| [ADR-1588](1588-the-jwt-validator-refuses-a-negative-clock-skew-as-every-other-validator-in-the-product-does.md) | The JWT validator refuses a negative clock skew, as every other validator in the product does | Accepted (amended by 1659) |
| [ADR-1589](1589-every-package-carries-a-description-of-its-own-and-the-packing-folder-guard-refuses-one-without.md) | Every package carries a description of its own, and the packing-folder guard refuses one without (amends 1559) | Accepted |
| [ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md) | An AKP key is created through the key factory as an RSA or elliptic-curve key is (amends 1118) | Moved to NCodeGroup/Secrets |
| [ADR-1591](1591-the-api-map-takes-the-toolchains-schema-and-is-drawn-by-its-apimap-component.md) | The API map takes the toolchain's schema and is drawn by its ApiMap component (amends 1570) | Superseded by 1719 |
| [ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md) | The key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's (supersedes 1562; amends 1068, 1118, 1119, 1389, 1390, 1538, 1560, 1561, 1569, 1573, 1580, 1584, 1585) | Accepted (amended by 1610, 1714) |
| [ADR-1610](1610-the-packages-copy-the-key-models-helpers-they-call-and-only-a-key-type-an-algorithm-accepts-needs-a-projection.md) | The packages copy the key model's helpers they call, and only a key type an algorithm accepts needs a projection (amends 1592) | Accepted (amended by 1715, 1720) |
| [ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md) | A JWE payload decompresses only up to a configured limit, and a failed decompression is an error of its own | Accepted |
| [ADR-1612](1612-no-project-of-the-product-allows-unsafe-code-and-a-build-guard-refuses-one-that-does.md) | No project of the product allows unsafe code, and a build guard refuses one that does | Accepted |
| [ADR-1613](1613-the-csharp-instruction-file-is-the-projects-own-so-its-named-local-rule-says-it-binds-production-code-only.md) | The C# instruction file is the project's own, so its named-local rule says it binds production code only | Accepted |
| [ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md) | Remote key sets and provider metadata are the package pair NCode.Jose.Discovery, which fetches through IHttpClientFactory | Accepted (amended by 1633) |
| [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md) | A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core | Accepted (amended by 1676 and 1728) |
| [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md) | A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an unknown kid | Accepted (amended by 1665, 1676, 1679) |
| [ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md) | A fetched JWK Set yields only public keys through the projection catalog, and a set with a private member is refused | Accepted (amended by 1715) |
| [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md) | Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one requested | Accepted (amended by 1652, 1727 and 1728) |
| [ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md) | A failed discovery fetch throws a DiscoveryException with a machine-readable code, and a stale answer is logged | Accepted |
| [ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md) | ASP.NET Core support is the opt-in package NCode.Jwt.AspNetCore, the only package that references ASP.NET Core (amends 1549 and 1557) | Accepted |
| [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md) | The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the Authorization header | Accepted (amended by 1634, 1659, 1660, 1671) |
| [ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md) | A validated token's principal is the JWT validator's claims identity, and the token is kept only when the host asks | Accepted |
| [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md) | A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503 | Accepted (amended by 1630, 1661, 1663) |
| [ADR-1625](1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md) | A JWK Set is published by an endpoint of the same package with its own media type, a configured max-age and an ETag | Accepted |
| [ADR-1626](1626-the-aspnet-core-package-is-trim-and-aot-compatible-and-its-options-are-set-in-code-and-validated-without-reflection.md) | The ASP.NET Core package is trim and AOT compatible, and its options are set in code and validated without reflection | Accepted |
| [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md) | The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can replace (amends 1580) | Accepted (amended by 1659) |
| [ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md) | A replay cache adds a key with an expiry only if it is absent, in one atomic call, and its in-memory default is bounded | Accepted (amended by 1716) |
| [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md) | A replay key is a hash of the issuer and jti, or of the key thumbprint and jti, kept until the token or proof is last accepted | Accepted (amended by 1716) |
| [ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md) | A replay cache that cannot answer fails the validation closed with the code replay_cache_unavailable, answered with 503 (amends 1624) | Accepted |
| [ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md) | The DPoP server nonce is a random value a nonce service rotates, required only when the host asks, and refused with use_dpop_nonce | Accepted (amended by 1716) |
| [ADR-1632](1632-a-dpop-bound-tokens-cnf-jkt-must-equal-the-proofs-jwk-thumbprint-compared-ordinally-and-an-unbound-token-is-refused-with-a-proof.md) | A DPoP-bound token's cnf.jkt must equal the proof's JWK thumbprint, compared ordinally, and an unbound token is refused with a proof | Accepted |
| [ADR-1633](1633-dpop-proofs-are-added-to-httpclient-requests-by-a-handler-of-the-opt-in-package-ncode-jose-dpop-http-which-retries-once-for-a-nonce.md) | DPoP proofs are added to HttpClient requests by a handler of the opt-in package NCode.Jose.DPoP.Http, which retries once for a nonce (amends 1614) | Accepted (amended by 1717) |
| [ADR-1634](1634-the-bearer-scheme-binds-an-authority-through-an-addjwtauthentication-overload-whose-action-also-receives-the-applications-services.md) | The Bearer scheme binds an authority through an AddJwtAuthentication overload whose action also receives the application's services (amends 1622) | Accepted |
| [ADR-1635](1635-metrics-and-traces-use-system-diagnostics-alone-each-packages-meter-comes-from-the-hosts-imeterfactory-and-its-activity-source-is-static.md) | Metrics and traces use System.Diagnostics alone, each package's meter comes from the host's IMeterFactory, and its activity source is static | Accepted |
| [ADR-1636](1636-each-package-names-its-meter-and-activity-source-after-itself-and-its-instruments-attributes-and-spans-in-opentelemetrys-dotted-style.md) | Each package names its meter and activity source after itself, and its instruments, attributes and spans in OpenTelemetry's dotted style | Accepted (amended by 1655) |
| [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md) | Each token and cryptographic operation records one duration histogram and one span, tagged with its algorithm and outcome | Accepted (amended by 1655, 1670, 1676, 1680, 1697, 1733, 1739) |
| [ADR-1638](1638-no-token-claim-key-identifier-key-material-header-value-or-exception-message-reaches-telemetry-and-a-failure-is-recorded-as-its-code.md) | No token, claim, key identifier, key material, header value or exception message reaches telemetry, and a failure is recorded as its code | Accepted |
| [ADR-1639](1639-telemetry-with-no-listener-costs-one-check-and-allocates-nothing-and-a-benchmark-of-the-public-operations-shows-it.md) | Telemetry with no listener costs one check and allocates nothing, and a benchmark of the public operations shows it | Accepted |
| [ADR-1640](1640-the-dpop-scheme-validates-the-token-then-its-proof-and-answers-each-failure-code-as-rfc-9449-names-it.md) | The DPoP scheme validates the token, then its proof, and answers each failure code as RFC 9449 names it | Accepted (amended by 1661) |
| [ADR-1641](1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md) | The token profiles cover eight kinds of OAuth and OpenID Connect JWT and leave out every endpoint and transport | Accepted |
| [ADR-1642](1642-the-token-profiles-live-in-the-ncode-jwt-package-pair-their-entry-points-in-the-namespace-ncode-jwt-profiles.md) | The token profiles live in the NCode.Jwt package pair, their entry points in the namespace NCode.Jwt.Profiles | Accepted |
| [ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md) | A token profile is one validation extension method and one encoding builder, and adds a handler only for a rule no requirement expresses | Accepted (amended by 1685, 1718, 1729) |
| [ADR-1644](1644-the-token-profiles-reuse-each-jwt-failure-code-whose-meaning-is-the-same-and-add-eleven-codes-to-the-open-set.md) | The token profiles reuse each JWT failure code whose meaning is the same and add eleven codes to the open set | Accepted |
| [ADR-1645](1645-each-token-profile-checks-typ-through-tokentyperequirement-and-accepts-an-untyped-token-only-where-its-specification-permits-one.md) | Each token profile checks typ through TokenTypeRequirement, and accepts an untyped token only where its specification permits one | Accepted |
| [ADR-1646](1646-a-token-profile-keeps-no-state-and-the-caller-adds-the-replay-requirement-where-one-time-use-is-wanted.md) | A token profile keeps no state, and the caller adds the replay requirement where one-time use is wanted | Accepted |
| [ADR-1647](1647-every-shipping-package-is-trim-and-aot-compatible-unless-its-readme-says-otherwise-and-json-type-information-comes-from-the-options-resolver.md) | Every shipping package is trim and AOT compatible unless its readme says otherwise, and JSON type information comes from the options' resolver | Accepted |
| [ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md) | SD-JWT VC implements draft 28 and Token Status List draft 21, and a later revision is taken by a record of its own (amends 1405) | Accepted |
| [ADR-1649](1649-the-sd-jwt-vc-profile-stays-in-ncode-jwt-sdjwt-and-the-token-status-list-spans-ncode-jose-abstractions-ncode-jwt-and-ncode-cwt.md) | The SD-JWT VC profile stays in NCode.Jwt.SdJwt, and the Token Status List spans NCode.Jose.Abstractions, NCode.Jwt and NCode.Cwt | Accepted |
| [ADR-1650](1650-a-status-list-has-1-2-4-or-8-bits-per-token-decompresses-only-up-to-a-stated-limit-requires-exp-and-reads-ttl-as-a-cache-hint.md) | A status list has 1, 2, 4 or 8 bits per token, decompresses only up to a stated limit, requires exp and reads ttl as a cache hint | Accepted |
| [ADR-1651](1651-a-tokens-status-is-read-through-a-resolver-the-caller-supplies-and-a-status-list-counts-only-when-its-token-verifies-and-its-sub-equals-the-uri.md) | A token's status is read through a resolver the caller supplies, and a status list counts only when its token verifies and its sub equals the URI | Accepted (amended by 1663, 1676, 1732) |
| [ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md) | An SD-JWT VC issuer's key comes from an x5c chain to a stated trust anchor or from its JWT VC Issuer Metadata through NCode.Jose.Discovery (amends 1618) | Accepted (amended by 1664, 1677) |
| [ADR-1653](1653-sd-jwt-vc-type-metadata-is-neither-fetched-nor-applied-and-vct-integrity-is-checked-against-a-document-only-the-caller-supplies.md) | SD-JWT VC type metadata is neither fetched nor applied, and vct#integrity is checked against a document only the caller supplies | Accepted |
| [ADR-1654](1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md) | A COSE signer's x5chain supplies its key only once the caller's X509ChainPolicy builds it to the caller's own trust anchors (amends 1409) | Accepted (amended by 1668 and 1730) |
| [ADR-1655](1655-a-cose-countersignature-is-rfc-9338s-version-2-written-into-an-encoded-message-and-verified-one-by-one-against-the-layer-it-counters.md) | A COSE countersignature is RFC 9338's version 2, written into an encoded message and verified one by one against the layer it counters (amends 1409, 1636, 1637) | Accepted (amended by 1670) |
| [ADR-1659](1659-a-negative-clock-skew-fails-the-aspnet-core-schemes-at-start-and-a-negative-dpop-proof-lifetime-throws-before-a-proof-is-read.md) | A negative clock skew fails the ASP.NET Core schemes at start, and a negative DPoP proof lifetime throws before a proof is read (amends 1580, 1588, 1622, 1627) | Accepted (amended by 1671) |
| [ADR-1660](1660-a-blank-authorization-value-is-a-malformed-header-answered-with-invalid-request.md) | A blank Authorization value is a malformed header, answered with invalid_request (amends 1622) | Accepted |
| [ADR-1661](1661-a-dpop-proofs-htu-carries-no-userinfo-the-dpop-schemes-proof-algorithms-are-registered-asymmetric-ones-and-a-503-carries-no-challenge.md) | A DPoP proof's htu carries no userinfo, the DPoP scheme's proof algorithms are registered asymmetric ones, and a 503 carries no challenge (amends 1580, 1624, 1640) | Accepted |
| [ADR-1662](1662-every-await-under-src-takes-configureawait-false-which-ca2007-enforces-except-in-the-aspnet-core-package.md) | Every await under src takes ConfigureAwait(false), which CA2007 enforces, except in the ASP.NET Core package | Accepted |
| [ADR-1663](1663-a-status-list-outage-is-answered-with-503-by-the-bearer-and-dpop-schemes.md) | A status list outage is answered with 503 by the Bearer and DPoP schemes (amends 1624, 1651) | Accepted |
| [ADR-1664](1664-a-jwt-whose-key-comes-from-an-x5c-chain-has-its-iss-bound-to-the-certificate-by-a-requirement-of-the-jwt-validator.md) | A JWT whose key comes from an x5c chain has its iss bound to the certificate by a requirement of the JWT validator (amends 1652) | Accepted (amended by 1677) |
| [ADR-1665](1665-a-jwt-vc-issuer-metadata-document-whose-jwks-lacks-a-tokens-kid-is-fetched-again-at-most-once-per-cooldown.md) | A JWT VC Issuer Metadata document whose jwks lacks a token's kid is fetched again at most once per cooldown (amends 1616) | Accepted |
| [ADR-1666](1666-a-cwts-status-is-checked-by-the-cwt-validator-after-every-other-rule-through-the-check-its-parameters-carry.md) | A CWT's status is checked by the CWT validator after every other rule, through the check its parameters carry | Accepted |
| [ADR-1668](1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md) | One type of NCode.Jose.Abstractions builds every x5c and x5chain to the caller's own trust anchors and states the rule their policy obeys (amends 1654) | Accepted (amended by 1683) |
| [ADR-1670](1670-a-standalone-cose-countersignature-carries-tag-19-and-a-cwt-is-countersigned-and-its-countersignatures-required-through-ncode-cwt.md) | A standalone COSE countersignature carries tag 19, and a CWT is countersigned and its countersignatures required through NCode.Cwt (amends 1410, 1637, 1655) | Accepted |
| [ADR-1671](1671-a-jwt-policy-no-token-can-pass-is-refused-by-its-builders-by-the-validator-before-it-reads-a-token-and-by-the-aspnet-core-schemes-at-start.md) | A JWT policy no token can pass is refused by its builders, by the validator before it reads a token and by the ASP.NET Core schemes at start (amends 1622, 1659) | Accepted (amended by 1682) |
| [ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md) | NCode.Jose.Discovery ships an HTTP status list token resolver that follows a bounded number of redirects and caches each token within its ttl and exp (amends 1615, 1616, 1637, 1651) | Accepted |
| [ADR-1677](1677-the-x5c-key-resolver-is-a-service-of-the-jwt-library-that-addjwtlibrary-registers.md) | The x5c key resolver is a service of the JWT library that AddJwtLibrary registers (amends 1652 and 1664) | Accepted |
| [ADR-1678](1678-a-test-disposes-an-asynchronously-disposable-value-with-await-using-which-an-analyzer-rule-enforces.md) | A test disposes an asynchronously disposable value with await using, which an analyzer rule enforces (amends 1549) | Accepted (amended by 1723) |
| [ADR-1679](1679-one-cached-document-source-type-caches-every-discovery-document-and-each-kind-supplies-only-its-fetch-read-and-lifetime.md) | One cached document source type caches every discovery document, and each kind supplies only its fetch, read and lifetime (amends 1616) | Accepted |
| [ADR-1680](1680-a-cwt-is-encrypted-after-issuance-through-icwtissuer-encrypt-and-the-cwt-parameters-own-their-collections.md) | A CWT is encrypted after issuance through ICwtIssuer.Encrypt, and the CWT parameters own their collections (amends 1410, 1637) | Accepted (amended by 1683) |
| [ADR-1681](1681-the-jose-serializer-writes-a-jwss-x5c-from-its-signing-keys-certificates-when-the-signatures-options-ask.md) | The JOSE serializer writes a JWS's x5c from its signing key's certificates when the signature's options ask | Accepted |
| [ADR-1682](1682-trustedaudiencerequirement-refuses-an-empty-set-or-a-null-or-empty-audience-and-a-start-failure-lists-only-the-algorithms-a-list-can-name.md) | TrustedAudienceRequirement refuses an empty set or a null or empty audience, and a start failure lists only the algorithms a list can name (amends 1671) | Accepted |
| [ADR-1683](1683-the-cose-and-cwt-parameters-and-options-own-their-collections-and-an-anchored-chain-builds-from-the-policy-it-checks.md) | The COSE and CWT parameters and options own their collections, and an anchored chain builds from the policy it checks (amends 1668, 1680) | Accepted |
| [ADR-1684](1684-a-jwt-requirement-refuses-a-null-or-empty-claim-name-value-or-failure-code-where-it-is-built.md) | A JWT requirement refuses a null or empty claim name, value or failure code where it is built | Accepted |
| [ADR-1685](1685-the-token-profile-builders-share-a-base-that-takes-the-encoders-signature-header-and-status-settings.md) | The token profile builders share a base that takes the encoder's signature header and status settings (amends 1643) | Accepted (amended by 1686, 1729, 1746) |
| [ADR-1686](1686-the-jose-jwt-and-sd-jwt-parameters-and-options-own-their-collections-and-keep-a-json-dictionarys-order.md) | The JOSE, JWT and SD-JWT parameters and options own their collections and keep a JSON dictionary's order (amends 1685) | Accepted |
| [ADR-1687](1687-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md) | A project outside src/ sets IsPackable to false in its own project file, the file the template's scripts read (amends 1559) | Accepted |
| [ADR-1688](1688-a-jwt-validation-applies-the-requirements-and-clock-skew-it-checked-and-the-jose-serializer-refuses-a-callers-zip.md) | A JWT validation applies the requirements and clock skew it checked, and the JOSE serializer refuses a caller's zip | Accepted |
| [ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md) | Every package ships stable at one shared version, and a draft specification's API is marked experimental | Accepted (amended by 1696, 1698) |
| [ADR-1690](1690-the-public-api-names-each-concept-one-way-and-its-types-signatures-and-failures-follow-one-set-of-rules.md) | The public API names each concept one way, and its types, signatures and failures follow one set of rules (amends 1538) | Accepted |
| [ADR-1691](1691-the-algorithms-pages-tables-are-written-by-tests-from-the-algorithms-the-packages-register.md) | The algorithms page's tables are written by tests from the algorithms the packages register | Accepted |
| [ADR-1692](1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md) | The parsers of untrusted input are fuzzed with SharpFuzz and libFuzzer, and only a documented failure refuses an input | Accepted (amended by 1724) |
| [ADR-1693](1693-keys-plaintext-and-payloads-are-held-in-sensitive-rentals-or-zeroed-stack-buffers-nonces-and-salts-are-public-and-a-decryption-can-write-to-the-callers-buffer.md) | Keys, plaintext and payloads are held in sensitive rentals or zeroed stack buffers, nonces and salts are public, and a decryption can write to the caller's buffer (amends 1567) | Accepted |
| [ADR-1694](1694-a-jose-json-message-carries-at-most-a-configured-number-of-signatures-and-recipients-and-one-with-more-is-refused-before-any-key-is-used.md) | A JOSE JSON message carries at most a configured number of signatures and recipients, and one with more is refused before any key is used | Accepted |
| [ADR-1695](1695-a-pbes2-algorithm-writes-owasps-iteration-count-for-its-hash-by-default-and-refuses-a-count-below-1000-or-above-twice-it.md) | A PBES2 algorithm writes OWASP's iteration count for its hash by default and refuses a count below 1000 or above twice it | Accepted |
| [ADR-1696](1696-a-major-versions-release-candidates-are-published-by-hand-as-prereleases-and-each-ships-the-public-api.md) | A major version's release candidates are published by hand as prereleases, and each ships the public API (amends 1689) | Accepted |
| [ADR-1697](1697-a-nested-jwts-enclosed-header-is-checked-after-its-jwe-is-decrypted-and-a-discovery-fetch-is-tagged-with-its-document.md) | A Nested JWT's enclosed header is checked after its JWE is decrypted, and a discovery fetch is tagged with its document (amends 1154 and 1637) | Accepted |
| [ADR-1698](1698-a-package-of-major-1-or-more-a-release-candidate-included-fails-its-build-over-an-ncodegroup-package-below-1-0-0.md) | A package of major 1 or more, a release candidate included, fails its build over an NCodeGroup package below 1.0.0 (amends 1689) | Accepted |
| [ADR-1699](1699-an-oth-member-that-is-an-empty-array-carries-no-private-key-and-the-json-web-key-screen-passes-it.md) | An oth member that is an empty array carries no private key, and the JSON Web Key screen passes it (amends 1573 and 1584) | Accepted |
| [ADR-1700](1700-a-jose-message-whose-algorithm-doesnt-accept-the-key-is-refused-with-a-joseinvalidalgorithmexception-before-the-key-is-used.md) | A JOSE message whose algorithm doesn't accept the key is refused with a JoseInvalidAlgorithmException before the key is used (amends 1282 and 1389) | Accepted |
| [ADR-1703](1703-a-security-fix-ships-as-a-patch-of-the-current-majors-latest-minor-and-of-the-previous-majors-for-180-days-after-the-next-major.md) | A security fix ships as a patch of the current major's latest minor, and of the previous major's for 180 days after the next major | Accepted |
| [ADR-1704](1704-ed25519-multiplies-the-base-point-through-a-precomputed-table-and-verifies-in-variable-time-over-public-values.md) | Ed25519 multiplies the base point through a precomputed table and verifies in variable time over public values (amends 1390) | Accepted (amended by 1705) |
| [ADR-1705](1705-ed448-multiplies-the-base-point-through-a-precomputed-table-and-verifies-in-variable-time-over-public-values.md) | Ed448 multiplies the base point through a precomputed table and verifies in variable time over public values (amends 1390 and 1704) | Accepted |
| [ADR-1710](1710-a-claim-a-nested-jwts-jwe-header-replicates-is-checked-against-its-payload-by-a-requirement-the-caller-adds.md) | A claim a Nested JWT's JWE header replicates is checked against its payload by a requirement the caller adds | Accepted |
| [ADR-1713](1713-random-text-comes-from-binarytextencoding-createrandomstring.md) | Random text comes from BinaryTextEncoding.CreateRandomString (amends 1567) | Accepted |
| [ADR-1714](1714-a-keys-exported-public-json-web-key-carries-its-certificate-chain-and-sha-256-thumbprint.md) | A key's exported public JSON Web Key carries its certificate chain and SHA-256 thumbprint (amends 1592) | Accepted |
| [ADR-1715](1715-the-projection-catalog-exports-and-imports-public-json-web-keys-and-sets-through-public-members.md) | The projection catalog exports and imports public JSON Web Keys and sets through public members (amends 1610, 1617) | Accepted |
| [ADR-1716](1716-a-replay-cache-and-a-dpop-nonce-service-keep-a-separate-state-for-each-partition-a-caller-names.md) | A replay cache and a DPoP nonce service keep a separate state for each partition a caller names (amends 1628, 1629, 1631) | Accepted |
| [ADR-1717](1717-a-dpop-client-can-sign-each-request-with-the-key-a-resolver-returns-and-reuse-the-nonce-challenge-reader-and-store.md) | A DPoP client can sign each request with the key a resolver returns, and reuse the nonce challenge reader and store (amends 1633) | Accepted |
| [ADR-1718](1718-an-id-token-and-a-signed-userinfo-response-are-built-by-their-own-encoding-builders.md) | An ID token and a signed UserInfo response are built by their own encoding builders (amends 1643) | Accepted (amended by 1746) |
| [ADR-1719](1719-the-site-shows-the-generated-api-reference-of-every-package-and-has-no-api-map.md) | The site shows the generated API reference of every package and has no API map (supersedes 1591; amends 1570) | Accepted |
| [ADR-1720](1720-an-algorithm-checks-its-key-through-the-algorithm-contract-and-the-packages-hold-no-copy-of-a-key-model-helper.md) | An algorithm checks its key through the algorithm contract, and the packages hold no copy of a key-model helper (amends 1610) | Accepted |
| [ADR-1722](1722-the-credential-selector-takes-the-current-key-the-algorithm-accepts-and-signs-only-with-a-key-that-holds-its-private-half.md) | The credential selector takes the current key the algorithm accepts, and signs only with a key that holds its private half (amends NCodeGroup/Secrets ADR-1579) | Accepted |
| [ADR-1723](1723-ncj0007-skips-a-dispose-call-inside-a-lambda-converted-to-an-expression-tree.md) | NCJ0007 skips a Dispose() call inside a lambda converted to an expression tree (amends 1678) | Accepted |
| [ADR-1724](1724-property-tests-with-fscheck-check-the-invariants-and-a-fuzz-target-reads-token-status-lists.md) | Property tests with FsCheck check the invariants, and a fuzz target reads Token Status Lists (amends 1692) | Accepted (amended by 1725) |
| [ADR-1725](1725-three-fuzz-targets-read-asymmetric-jose-messages-compressed-jwe-payloads-and-dpop-responses.md) | Three fuzz targets read asymmetric JOSE messages, compressed JWE payloads and DPoP responses (amends 1724) | Accepted (amended by 1726) |
| [ADR-1726](1726-two-fuzz-targets-read-provider-metadata-documents-and-the-authorization-headers-bearer-tokens.md) | Two fuzz targets read provider metadata documents and the Authorization header's bearer tokens (amends 1725) | Accepted |
| [ADR-1727](1727-a-host-gets-the-metadata-source-of-an-issuer-named-at-run-time-from-a-resolver-that-keeps-one-source-per-issuer-and-kind.md) | A host gets the metadata source of an issuer named at run time from a resolver that keeps one source per issuer and kind (amends 1618) | Accepted |
| [ADR-1728](1728-a-configured-discovery-source-may-fetch-over-http-from-a-loopback-host-when-its-options-opt-in.md) | A configured discovery source may fetch over http from a loopback host when its options opt in (amends 1615, 1618) | Accepted |
| [ADR-1729](1729-the-access-token-builder-takes-the-callers-token-type-not-before-time-header-parameters-and-subject-claims.md) | The access token builder takes the caller's token type, not-before time, header parameters and subject claims (amends 1643, 1685) | Accepted |
| [ADR-1730](1730-a-cose-layers-x5bag-joins-its-chain-and-the-end-entitys-key-usage-must-allow-signatures.md) | A COSE layer's x5bag joins its chain, and the end-entity's key usage must allow signatures (amends 1654) | Accepted |
| [ADR-1731](1731-a-cwts-claims-in-a-cose-header-are-protected-and-must-match-its-claims-set.md) | A CWT's claims in a COSE header are protected and must match its claims set (amends 1409) | Accepted |
| [ADR-1732](1732-the-sd-jwt-verifier-checks-a-credentials-status-through-a-status-resolver-its-parameters-carry-and-a-list-it-cant-fetch-fails-closed-unless-they-accept-it.md) | The SD-JWT verifier checks a credential's status through a status resolver its parameters carry, and a list it can't fetch fails closed unless they accept it (amends 1651) | Accepted (amended by 1738) |
| [ADR-1733](1733-cose-and-cwt-decrypt-asynchronously-so-a-recipient-key-in-a-key-management-service-unwraps-the-content-key.md) | COSE and CWT decrypt asynchronously, so a recipient key in a key management service unwraps the content key (amends 1565, 1637) | Accepted (amended by 1739, 1744) |
| [ADR-1734](1734-cose-aes-ccm-and-chacha20-poly1305-are-content-encryption-algorithms-the-cose-package-holds-for-cose-alone.md) | COSE AES-CCM and ChaCha20/Poly1305 are content encryption algorithms the COSE package holds for COSE alone (amends 1409, 1691) | Accepted |
| [ADR-1735](1735-cose-ecdh-es-derives-its-content-key-with-hkdf-over-the-registered-key-agreements.md) | COSE ECDH-ES derives its content key with HKDF over the registered key agreements (amends 1409) | Accepted (amended by 1736, 1742, 1743) |
| [ADR-1736](1736-cose-ecdh-with-key-wrap-derives-a-key-encryption-key-with-hkdf-and-wraps-with-the-jose-aes-key-wrap.md) | COSE ECDH with key wrap derives a key-encryption key with HKDF and wraps with the JOSE AES key wrap (amends 1409, 1735) | Accepted (amended by 1743) |
| [ADR-1737](1737-a-cose-partial-iv-makes-its-nonce-with-a-base-iv-the-callers-parameters-give.md) | A COSE Partial IV makes its nonce with a Base IV the caller's parameters give (amends 1409) | Accepted (amended by 1740, 1741) |
| [ADR-1738](1738-the-sd-jwt-verification-result-says-when-a-credential-passed-with-its-status-unavailable.md) | The SD-JWT verification result says when a credential passed with its status unavailable (amends 1732) | Accepted |
| [ADR-1739](1739-a-cose-mac-message-verifies-asynchronously-so-a-recipient-key-in-a-key-management-service-unwraps-its-mac-key.md) | A COSE MAC message verifies asynchronously, so a recipient key in a key management service unwraps its MAC key (amends 1565, 1637, 1733) | Accepted |
| [ADR-1740](1740-a-symmetric-cose-key-is-read-with-its-base-iv-beside-its-secret-key.md) | A symmetric COSE_Key is read with its Base IV beside its secret key (amends 1409, 1737) | Accepted |
| [ADR-1741](1741-a-cwts-parameters-pass-a-base-iv-and-a-partial-iv-to-its-encryption-layer.md) | A CWT's parameters pass a Base IV and a Partial IV to its encryption layer (amends 1737) | Accepted |
| [ADR-1742](1742-cose-ecdh-ss-names-its-senders-static-key-and-a-cose-mac-takes-ecdh-recipients.md) | COSE ECDH-SS names its sender's static key, and a COSE_Mac takes ECDH recipients (amends 1735) | Accepted (amended by 1743, 1745) |
| [ADR-1743](1743-cose-ecdh-with-aes-key-wrap-is-a-recipient-of-cose-encrypt-and-cose-mac-beside-others.md) | COSE ECDH with AES key wrap is a recipient of COSE_Encrypt and COSE_Mac beside others (amends 1735, 1736, 1742) | Accepted |
| [ADR-1744](1744-an-invalidoperationexception-from-a-cose-recipients-key-unwrap-propagates.md) | An InvalidOperationException from a COSE recipient's key unwrap propagates (amends 1733) | Accepted |
| [ADR-1745](1745-a-cwts-validation-parameters-pass-ecdh-ss-sender-keys-to-its-cose-layers.md) | A CWT's validation parameters pass ECDH-SS sender keys to its COSE layers (amends 1742) | Accepted |
| [ADR-1746](1746-the-id-token-builder-takes-encryption-header-parameters-and-subject-claims.md) | The ID token builder takes encryption header parameters and subject claims (amends 1685, 1718) | Accepted |
| [ADR-1747](1747-the-ecdh-ss-key-wrap-examples-are-written-again-through-the-existing-random-source-and-c54-is-excluded.md) | The ECDH-SS key wrap examples are written again through the existing random source, and C.5.4 is excluded | Accepted |
| [ADR-1751](1751-a-new-major-version-of-ncode-secrets-is-a-new-major-version-of-ncode-jose.md) | A new major version of NCode.Secrets is a new major version of NCode.Jose | Accepted |
