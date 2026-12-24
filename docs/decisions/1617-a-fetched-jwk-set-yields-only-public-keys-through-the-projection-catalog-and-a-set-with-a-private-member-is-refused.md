# 1617. A fetched JWK Set yields only public keys through the projection catalog, and a set with a private member is refused

- **Status:** Accepted (amended by 1715)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 7517 §5: a JWK Set is a JSON object with a `keys` array, whose member names MUST be unique; implementations SHOULD
ignore keys whose `kty` they don't understand, that miss required members, or whose values are out of range. OpenID
Connect Discovery 1.0 §3: the set at `jwks_uri` MUST NOT contain private or symmetric key values, and a key's bare
values MUST be present beside an `x5c` and match it.

`JsonWebKey` holds only public members, and a set carrying a private key is refused whole
([ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)
decisions 1 and 3). The extension members `ContainsPrivateKeyMaterial` and `TryCreateJsonWebKey` of
`IJsonWebKeyProjectionCatalog` (`src/NCode.Jose.Abstractions/JsonWebKeys/JsonWebKeyProjectionCatalogExtensions.cs`) hold
the product's one rule for an element read from outside, failing closed for an unregistered `kty`
([ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md),
[ADR-1585](1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md),
[ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)
decision 4).

`src/NCode.Jose/DPoP/DefaultDPoPProofService.cs` imports a public JWK through its projection and descriptor:
`ISecretKeyTypeCatalog.TryGet(projection.KeyType)`, `IsAsymmetric`, `projection.ReadPublicKey(element)`,
`descriptor.ImportPublicKey(metadata, parameters)`, treating an `ArgumentException`, `FormatException`, `JsonException`,
`NotSupportedException` or `CryptographicException` as a key it can't import. `KeyMetadata` carries `KeyId`, `Use` and
`Algorithm` among others (NCodeGroup/Secrets), and the JWT validator keeps the keys whose use and algorithm fit the
token. `SecretKey` is not disposable.

`JsonDocumentOptions.AllowDuplicateProperties` set to `false` makes a parse throw a `JsonException` for a duplicate
member name (.NET 10 API reference).

## Decision

**A fetched JWK Set is screened whole for private members first; each key is then built with `TryCreateJsonWebKey` and
imported as a public `SecretKey` through its key type's projection and descriptor, a key the host can't import is
skipped, and a set with a private member is refused.**

1. **The document.** Parsed with `AllowDuplicateProperties` `false`; a body that isn't a JSON object with a `keys`
   array, or holds a duplicate member name, fails with `document_invalid`. The set's other members are ignored.
2. **Screened whole, first.** Every object element of `keys` is screened with `ContainsPrivateKeyMaterial` before any
   key is built; when one carries a private member, an `oct` key's `k` among them, the set is refused with
   `private_key_refused`, and the message names the address and the key's position in `keys`, never a member's value.
3. **Built under the catalog's rule.** Each object element is built with `TryCreateJsonWebKey` and skipped when that
   returns `false` (no `kty`), when its projection is `null` (an unregistered `kty`), or when its key type isn't
   asymmetric. An element that isn't a JSON object is skipped.
4. **Imported as a public key.** `projection.ReadPublicKey(element)` and `descriptor.ImportPublicKey` import it with a
   `KeyMetadata` whose `KeyId`, `Use` and `Algorithm` are the JWK's `kid`, `use` and `alg` when they are strings. A key
   whose read or import throws one of those five exceptions is skipped and logged at debug level by its `kid` and
   `kty`; the other keys stay.
5. **`x5c` is not a trust path.** A key with an `x5c` is read as its projection reads it, and the chain is not
   validated; the HTTPS connection to an address the host configured is the key's provenance (RFC 7517 §9.1).
6. **The answer.** The imported keys, shared by every caller until the next refresh. A set with no importable key is the
   provider's answer, unlike a failure
   ([ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)
   decision 7), and the validator then fails with `key_not_found`. Keys that share a `kid` are all kept.

## Options considered

- **(a) Read the set with `JsonWebKeySet.Parse`.** Rejected: it needs every key type's descriptor at hand, while the
  catalog's two members already hold the one rule for an element read from outside.
- **(b) Skip a key with a private member and keep the rest.** Rejected: ADR-1573 decision 3 refuses the set whole; a
  publisher that discloses one private key has broken its set.
- **(c) Refuse the set for any key the host can't import.** Rejected: RFC 7517 §5 says to ignore such keys, and a
  provider adding a key type the host didn't register would stop every token.
- **(d) Validate each `x5c` chain.** Rejected: neither RFC 7517 nor OpenID Connect asks it of a `jwks_uri`, whose trust
  is the configured address over HTTPS.
- **(e) Screen the whole set, then build and import each key through the catalogs.** Chosen.

## Consequences

- A provider that publishes a private or symmetric key stops validation of its tokens until it removes it, and the
  cached set is dropped (ADR-1616 decision 6).
- A key of a type the host didn't register, such as OKP without the EdDSA package, is skipped, and its tokens fail with
  `key_not_found`.
- Smell: a fetched key built with a `JsonWebKey` constructor directly, a set read with `JsonWebKeySet.Parse`, or a
  fetched private member reaching the key model.

## References

- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) — a
  set that carries a private key is refused whole
- [ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md):
  The key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails
  closed
  — the catalog screens an element for private material
- [ADR-1585](1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md):
  The key type catalog builds a JSON Web Key under its registered key type's rules and reports its descriptor
  — the catalog builds a key under its key type's rules
- [ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  The key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's
  — the key model and the JSON Web Key form
- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an
  unknown kid
  — the cache and its stale window
- `src/NCode.Jose.Abstractions/JsonWebKeys/JsonWebKeyProjectionCatalogExtensions.cs`,
  `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs`
- RFC 7517 §5 and §9.1, OpenID Connect Discovery 1.0 §3, the .NET 10 API reference for
  `JsonDocumentOptions.AllowDuplicateProperties`, NCodeGroup/Secrets `KeyMetadata`
- [#122](https://github.com/NCodeGroup/Jose/issues/122) (this decision)
