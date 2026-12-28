<!-- template:package-header -->
# NCode.Cwt

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Cwt%2FNCode.Cwt.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Cwt#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Opt-in CBOR Web Tokens (CWT, RFC 8392) for NCode.Jose over its COSE library: issuance as `COSE_Sign1` or `COSE_Mac0`,
optionally inside `COSE_Encrypt0` or `COSE_Encrypt`, and fail-closed validation of algorithms, keys, issuer, audience,
lifetime and token type. A token's claims are read only after its COSE layer verifies. A `COSE_Sign1` token signs with
post-quantum ML-DSA (FIPS 204, RFC 9964) as with a classical algorithm, wherever the platform supports ML-DSA.

A second party countersigns a token with an RFC 9338 countersignature, carried in the token or standalone, and a
validator whose policy names the countersigners refuses a token that none of them countersigned. `ICwtIssuer.Encrypt`
encrypts a token after it is countersigned, keeping its CWT tag.

A token also carries the claims its issuer names in a protected `CWT Claims` header parameter (RFC 9597), which a
recipient can read before it verifies the token, and the validator refuses a token whose header claims are unprotected
or differ from its claims set.

`AddCwtLibrary()` also registers `ICwtStatusListTokenService`, which issues and reads a Token Status List's token in CWT
form, typed `application/statuslist+cwt`, and the validator checks a token's own status in such a list when its
parameters set `TokenStatusCheck`.

## Registration

`builder.AddCwtLibrary()` extends the `IServiceBuilder<CoseLibrary>` that `AddCoseLibrary()` returns, registers
`ICwtIssuer` and `ICwtValidator`, and returns `IServiceBuilder<CwtLibrary>`.

<!-- snippet: CwtRegistration -->
```cs
services.AddSecretsLibrary().AddJoseLibrary().AddCoseLibrary().AddCwtLibrary();
```
<!-- endSnippet -->

## Related Packages

- `NCode.Cwt.Abstractions` holds the contracts this package implements.
- `NCode.Cose` is the COSE library it builds on.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1410](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md):
  a CWT is validated fail-closed and its claims are read only after its COSE layer verifies.
- [ADR-1670](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1670-a-standalone-cose-countersignature-carries-tag-19-and-a-cwt-is-countersigned-and-its-countersignatures-required-through-ncode-cwt.md):
  a standalone COSE countersignature carries tag 19, and a CWT is countersigned and its countersignatures required
  through NCode.Cwt.
- [ADR-1680](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1680-a-cwt-is-encrypted-after-issuance-through-icwtissuer-encrypt-and-the-cwt-parameters-own-their-collections.md):
  a CWT is encrypted after issuance through `ICwtIssuer.Encrypt`, and the CWT parameters own their collections.
- [ADR-1731](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1731-a-cwts-claims-in-a-cose-header-are-protected-and-must-match-its-claims-set.md):
  a CWT's claims in a COSE header are protected and must match its claims set.
- [Support and compatibility policy](https://jose.ncode.io/reference/support-policy/): what a version number promises,
  which .NET releases the packages target, which versions get security fixes and how a public API is deprecated and
  removed.
