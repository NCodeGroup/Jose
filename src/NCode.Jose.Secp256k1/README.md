# NCode.Jose.Secp256k1

Opt-in secp256k1 support for NCode.Jose: the secp256k1 elliptic curve (JWK `crv` `secp256k1`) and the `ES256K` JWS
signature algorithm, ECDSA over secp256k1 with SHA-256 (RFC 8812), which accepts only keys on that curve.

## Registration

`builder.AddSecp256k1()` extends the `IServiceBuilder<JoseLibrary>` that `AddJoseLibrary()` returns. It registers the
curve and `ES256K` where the platform's cryptography supports the curve, and nothing where it does not, such as on
macOS. It is safe to call more than once.

## Related Packages

- `NCode.Jose` is the JOSE library this package extends.
- `NCode.Jose.EdDsa` is the other opt-in algorithm package.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1392](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md):
  ECDSA and EdDSA algorithms are fully specified and bound to their curve, and ES256K is opt-in.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
