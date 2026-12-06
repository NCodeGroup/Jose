# NCode.Cose.Abstractions

The contracts of CBOR Object Signing and Encryption (COSE, RFC 9052 / 9053) for NCode.Jose: the labels and values of
COSE maps, the algorithm, key type and curve vocabularies as registered data, the signer, recipient and verification
parameters, the `COSE_Key` converter, the `ICoseSerializer` and the `CoseLibrary` marker.

## Registration

The package holds contracts only and registers nothing: `AddCoseLibrary()` from `NCode.Cose` registers their
implementations.

## Related Packages

- `NCode.Cose` is the implementation.
- `NCode.Cwt.Abstractions` builds the CWT contracts on these.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [COSE and CWT](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/cose-and-cwt.md)
- [ADR-1409](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
