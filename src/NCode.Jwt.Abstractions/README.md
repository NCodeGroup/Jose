# NCode.Jwt.Abstractions

The contracts of the NCode.Jose product's JWT library: `IJwtEncoder` and `JwtEncodingParameters`, `IJwtValidator` with
`JwtValidationParameters`, its requirements (`TokenLifetimeRequirement`, `TokenTypeRequirement`, `ClaimValueRequirement`
and others) and `IJwtValidationHandler`, the decoded token (`DecodedJwt`, `UnverifiedJwt`), the validation result and
failure codes, and the `JwtLibrary` marker.

## Registration

The package holds contracts only and registers nothing: `AddJwtLibrary()` from `NCode.Jwt` registers their
implementations. `UseValidationKeys`, `UseDecryptionKeys` and `AddRequirement` build the parameters of one validation.

## Related Packages

- `NCode.Jwt` is the implementation.
- `NCode.Jose.Abstractions` holds the JOSE contracts these build on.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1154](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens by requirements and handlers under the caller's stated policy.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
