# NCode.Jose

JSON Object Signing and Encryption (JOSE) of the NCode.Jose product: JWS signing and JWE encryption in the compact
serialization, with detached JWS payloads, over the family's secret keys, with the RFC 7518 algorithms and ML-DSA built
in: RSA, ECDSA, HMAC and ML-DSA signatures; RSA-OAEP, AES key wrap, AES-GCM key wrap, direct, ECDH-ES and PBES2 key
management; AES-CBC-HMAC and AES-GCM content encryption; and DEFLATE compression. It also creates and validates DPoP
proofs.

Algorithms are registered data: each declares the key types and curves it serves, and a package adds one by registering
it, as the opt-in EdDSA and secp256k1 packages do.

## Registration

`builder.AddJoseLibrary()` extends the `IServiceBuilder<SecretsLibrary>` that `services.AddSecretsLibrary()` returns,
registers the JOSE serializer, encoder, credentials and default algorithms, and returns `IServiceBuilder<JoseLibrary>`,
which `AddJwtLibrary()`, `AddCoseLibrary()` and the opt-in algorithm packages extend.

```csharp
services.AddSecretsLibrary().AddJoseLibrary();
```

## Related Packages

- `NCode.Jose.Abstractions` holds the contracts this package implements.
- `NCode.Jose.EdDsa` and `NCode.Jose.Secp256k1` add opt-in algorithms, and `NCode.Jwt` builds JSON Web Tokens on this
  package.
- `NCode.Jose.Secrets` holds the secret keys that sign and encrypt.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1389](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md):
  one algorithm name serves every key type and curve it declares.
- [ADR-1392](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md):
  ECDSA and EdDSA algorithms are fully specified and bound to their curve.
- [ADR-1118](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md):
  ML-DSA post-quantum signatures ship in the core libraries.
- [NCodeGroup/identity ADR-1176](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1176-dpop-proofs-are-created-and-validated-by-a-jose-service.md):
  DPoP proofs are created and validated by a JOSE service.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
