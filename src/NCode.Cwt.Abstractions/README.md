# NCode.Cwt.Abstractions

The contracts of CBOR Web Tokens (CWT, RFC 8392) for NCode.Jose: the claims set (`CwtClaimsSet`) and its claim keys, the
issuer (`ICwtIssuer`) with its issuance parameters, the validator (`ICwtValidator`) with its fail-closed validation
parameters, result and failure codes, and the `CwtLibrary` marker.

## Registration

The package holds contracts only and registers nothing: `AddCwtLibrary()` from `NCode.Cwt` registers their
implementations.

## Related Packages

- `NCode.Cwt` is the implementation.
- `NCode.Cose.Abstractions` holds the COSE contracts these build on.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [COSE and CWT](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/cose-and-cwt.md)
- [ADR-1410](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md):
  a CWT is validated fail-closed.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
