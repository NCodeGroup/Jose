<!-- template:package-header -->
# NCode.Jwt.SdJwt

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jwt.SdJwt%2FNCode.Jwt.SdJwt.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jwt.SdJwt#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Opt-in Selective Disclosure for JWTs (SD-JWT, RFC 9901) for NCode.Jose: issuance with salted claim digests and decoys,
holder presentation with Key Binding JWTs, verification with recursive disclosure resolution, and SD-JWT VC
(draft-ietf-oauth-sd-jwt-vc-28): the profile (`dc+sd-jwt`, `vct`, `aka_vcts`, status) as data, the credential's types
on the verification result, its `vct#integrity` checked against a Type Metadata document you supply, and the issuer's
key from an `x5c` chain built to the trust anchors you name.

## Registration

`builder.AddSdJwt()`, or `builder.AddSdJwt(options => …)` to configure `SdJwtOptions`, extends the
`IServiceBuilder<JwtLibrary>` that `AddJwtLibrary()` returns. It registers `ISdJwtIssuer`, `ISdJwtHolder` and
`ISdJwtVerifier`, the `sha-256`, `sha-384` and `sha-512` digest algorithms and the `jwk` confirmation-key resolver,
with options validated when the host starts. It is safe to call more than once. The `IX509ChainKeyResolver` that
`UseX509CertificateChain` takes for an issuer's `x5c` chain is the one `AddJwtLibrary()` registers.

## Experimental APIs

SD-JWT VC and the Token Status List follow Internet-Drafts, so their APIs here carry `ExperimentalAttribute`:
`SdJwtProfiles.SdJwtVc`, `SdJwtVerificationParameters.TypeMetadataDocument`, the `CredentialType`,
`CredentialTypeAliases` and `IssuerCertificateSubject` of `SdJwtVerificationResult` and the `Success` overload that
takes them, and the failure codes `InvalidCredentialType`, `InvalidVctIntegrity` and `VctIntegrityMismatch` of
`SdJwtVerificationFailureCodes` carry `[Experimental("NCJEXP0001")]`, and `SdJwtIssuanceParameters.StatusListReference`
carries `[Experimental("NCJEXP0002")]`, as do `SdJwtVerificationParameters.StatusCheck`, `SdJwtStatusCheck`,
`ISdJwtStatusResolver`, `SdJwtStatusListResolver` and `SdJwtVerificationResult.IsStatusUnavailable`. The rest of
SD-JWT, RFC 9901, is stable.

The compiler reports an error where code uses an experimental API until that code's project suppresses its ID, such as
with `<NoWarn>$(NoWarn);NCJEXP0001;NCJEXP0002</NoWarn>` in the project file, and a minor release may change or
remove it
([ADR-1689](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)).

## Related Packages

- `NCode.Jwt` is the JWT library whose validator the verifier runs over.
- `NCode.Jose` signs and verifies the issuer-signed JWT and the Key Binding JWT.
- `NCode.Jose.Discovery` resolves an SD-JWT VC issuer's keys from its JWT VC Issuer Metadata, through
  `UseProviderMetadataSources` on the issuer-signed JWT's parameters; this package doesn't reference it.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1405](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md):
  selective disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator.
- [ADR-1652](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md):
  An SD-JWT VC issuer's key comes from an x5c chain to a stated trust anchor or from its JWT VC Issuer Metadata through
  NCode.Jose.Discovery
  and
  [ADR-1653](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1653-sd-jwt-vc-type-metadata-is-neither-fetched-nor-applied-and-vct-integrity-is-checked-against-a-document-only-the-caller-supplies.md):
  an SD-JWT VC issuer's key, and the credential's type and its integrity.
- [ADR-1664](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1664-a-jwt-whose-key-comes-from-an-x5c-chain-has-its-iss-bound-to-the-certificate-by-a-requirement-of-the-jwt-validator.md):
  a JWT whose key comes from an x5c chain has its iss bound to the certificate by a requirement of the JWT validator.
- [Support and compatibility policy](https://jose.ncode.io/reference/support-policy/): what a version number promises,
  which .NET releases the packages target, which versions get security fixes and how a public API is deprecated and
  removed.
