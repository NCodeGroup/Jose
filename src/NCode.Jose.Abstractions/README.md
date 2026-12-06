# NCode.Jose.Abstractions

The contracts of the NCode.Jose product's JOSE library: the algorithm model (`Algorithm`, `SignatureAlgorithm`,
`KeyManagementAlgorithm`, `AuthenticatedEncryptionAlgorithm`, `CompressionAlgorithm`) and its `IAlgorithmCollection`,
the signing, encryption and key-management credentials, `CompactJwt`, the JOSE serializer and encoder, DPoP proofs and
the JOSE exceptions.

## Registration

The package holds contracts only and registers nothing: `AddJoseLibrary()` from `NCode.Jose` registers their
implementations. A package that signs, encrypts or contributes an algorithm references this package rather than the
implementation.

## Related Packages

- `NCode.Jose` is the implementation.
- `NCode.Jose.Secrets.Abstractions` holds the secret keys the credentials carry.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1389](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md):
  one algorithm name serves every key type and curve it declares.
- [ADR-1565](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md):
  signing and content-key unwrapping are asynchronous from the algorithm to every caller.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
