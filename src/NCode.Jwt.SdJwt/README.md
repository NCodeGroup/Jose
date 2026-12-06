# NCode.Jwt.SdJwt

Opt-in Selective Disclosure for JWTs (SD-JWT, RFC 9901) for NCode.Jose: issuance with salted claim digests and decoys,
holder presentation with Key Binding JWTs, verification with recursive disclosure resolution, and the SD-JWT VC profile
(`dc+sd-jwt`, `vct`, status) as data.

## Registration

`builder.AddSdJwt()`, or `builder.AddSdJwt(options => …)` to configure `SdJwtOptions`, extends the
`IServiceBuilder<JwtLibrary>` that `AddJwtLibrary()` returns. It registers `ISdJwtIssuer`, `ISdJwtHolder` and
`ISdJwtVerifier`, the `sha-256`, `sha-384` and `sha-512` digest algorithms and the `jwk` confirmation-key resolver, with
options validated when the host starts. It is safe to call more than once.

## Related Packages

- `NCode.Jwt` is the JWT library whose validator the verifier runs over.
- `NCode.Jose` signs and verifies the issuer-signed JWT and the Key Binding JWT.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [Selective disclosure](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/capabilities/selective-disclosure.md)
- [ADR-1405](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md):
  selective disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
