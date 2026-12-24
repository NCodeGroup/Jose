# 1715. The projection catalog exports and imports public JSON Web Keys and sets through public members

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1610, 1617

## Context

A host that publishes its keys, or reads a JSON Web Key or a JWK Set it is given, needs a key's public JSON Web Key
and a key from a public one. NCode.Jose did both only inside its packages: `JsonWebKeySetEndpoint`, the DPoP proof
service, ECDH-ES and the COSE key converter each exported a public key by hand, and `NCode.Jose`, `NCode.Cose`,
`NCode.Jose.Discovery` and `NCode.Jwt.SdJwt` each held an internal copy of `SecretKeyTypeDescriptorExtensions`, as
ADR-1610 decision 1 has them, to import one. `JsonWebKeySetReader`, which reads a fetched set as ADR-1617 says, is
internal, so a host couldn't read a set the same way. A caller such as NCode.Identity wrote the same code again.

## Decision

**`JsonWebKeyProjectionCatalogExtensions`, in `NCode.Jose.Abstractions`, gives the export and the import as public
extension members of `IJsonWebKeyProjectionCatalog`, and the packages call them in place of their own code.**

1. **Export.** `TryExportPublicKey(secretKey, out publicKey)` exports a key's public JSON Web Key through its key
   type's projection, with its `kid`, `use` and `alg` and no private member, and answers `false` for a key type
   without a projection or a key without a public form. `ExportPublicKeySet(secretKeys, predicate)` exports the keys
   that pass the predicate, in order, and leaves out the keys `TryExportPublicKey` can't export.
2. **Import.** `ImportPublicKey(keyTypeCatalog, element, metadata)` imports a JSON Web Key as a public `SecretKey`
   and answers a `JsonWebKeyImportResult`: the key and its JSON Web Key, or a code of `JsonWebKeyImportFailureCodes`
   for the first check that failed. `TryImportPublicKey` answers the key alone.
3. **Sets.** `TryReadJsonWebKeySet(document, mode, out keySet)` refuses a document with a private member anywhere,
   as ADR-1617 decision 2 does, and `TryImportPublicKeys(keyTypeCatalog, keySet, mode, out keys)` imports a set's
   keys in order. `JsonWebKeySetReadMode.Lenient` skips a key that is malformed or can't be imported, as a relying
   party reads a set another party publishes; `Strict` fails the whole set, as a host reads a set it stores.
4. **The packages use them.** `JsonWebKeySetEndpoint`, `DefaultDPoPProofService`, `EcdhKeyManagementAlgorithm`,
   `DefaultCoseKeyConverter`, `DefaultSdJwtIssuer`, `JwkConfirmationKeyResolver` and `JsonWebKeySetReader` call
   these members, and the four internal copies of `SecretKeyTypeDescriptorExtensions` are removed. This amends
   ADR-1610 decision 1, which no longer lists that copy, and ADR-1617 decision 4, whose import the reader now makes
   with `ImportPublicKey`; it still skips a key that fails, as a lenient read does.

`JsonWebKeySetReader` stays internal: the catalog members are the public way to read a set, and the reader keeps
the fetch, the cache and the logging that ADR-1616 and ADR-1617 give it.

## Options considered

- **Extension members of the catalog (chosen).** One place screens, exports and imports, beside the projections it
  calls, and every package and host calls the same code.
- **Make `JsonWebKeySetReader` public.** It covers sets alone and carries the discovery package's fetch and logging.
- **Keep the internal copies.** Each package keeps a copy, and a host writes its own.

## Consequences

- A host publishes and reads keys with the members a package calls, and the failure codes name why a key fails.
- The strict mode refuses a set that the lenient mode would read with fewer keys, so a host chooses the mode where it
  reads a set.
- A change to the export or the import is made once, in `NCode.Jose.Abstractions`.

## References

- [ADR-1610](1610-the-packages-copy-the-key-models-helpers-they-call-and-only-a-key-type-an-algorithm-accepts-needs-a-projection.md)
  decision 1 and
  [ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md)
  decision 4, which this record amends.
- RFC 7517 §4 and §5.
- [#493](https://github.com/NCodeGroup/Jose/issues/493), [#496](https://github.com/NCodeGroup/Jose/issues/496) and
  [#499](https://github.com/NCodeGroup/Jose/issues/499).
