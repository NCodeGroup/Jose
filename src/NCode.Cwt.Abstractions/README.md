<!-- template:package-header -->
# NCode.Cwt.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Cwt.Abstractions%2FNCode.Cwt.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Cwt.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of CBOR Web Tokens (CWT, RFC 8392) for NCode.Jose: the claims set (`CwtClaimsSet`) and its claim keys, the
issuer (`ICwtIssuer`) with its issuance parameters, the validator (`ICwtValidator`) with its fail-closed validation
parameters, result and failure codes, and the `CwtLibrary` marker.

`ICwtStatusListTokenService` and `CwtStatusListTokenParameters`, in `NCode.Cwt.StatusLists`, issue and read a Token
Status List's token in CWT form, and `CwtTokenStatusCheck`, set as `CwtValidationParameters.TokenStatusCheck`, checks a
token's own status in such a list.

## Registration

The package holds contracts only and registers nothing: `AddCwtLibrary()` from `NCode.Cwt` registers their
implementations.

## Experimental APIs

The Token Status List follows an Internet-Draft, so its APIs here carry `[Experimental("NCJEXP0002")]`:
`CwtStatusListTokenParameters`, `ICwtStatusListTokenService`, `CwtTokenStatusCheck`,
`CwtValidationParameters.TokenStatusCheck`, `CwtIssuanceParameters.StatusListReference`, the claim keys
`CwtClaimKeys.Status`, `StatusList` and `TimeToLive`, and the status failure codes of `CwtValidationFailureCodes`,
such as `TokenStatusRefused`.

The compiler reports an error where code uses an experimental API until that code's project suppresses its ID, such as
with `<NoWarn>$(NoWarn);NCJEXP0001;NCJEXP0002</NoWarn>` in the project file, and a minor release may change or
remove it
([ADR-1689](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)).

## Related Packages

- `NCode.Cwt` is the implementation.
- `NCode.Cose.Abstractions` holds the COSE contracts these build on.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1410](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md):
  a CWT is validated fail-closed.
- [ADR-1670](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1670-a-standalone-cose-countersignature-carries-tag-19-and-a-cwt-is-countersigned-and-its-countersignatures-required-through-ncode-cwt.md):
  a standalone COSE countersignature carries tag 19, and a CWT is countersigned and its countersignatures required
  through NCode.Cwt.
- [ADR-1680](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1680-a-cwt-is-encrypted-after-issuance-through-icwtissuer-encrypt-and-the-cwt-parameters-own-their-collections.md):
  a CWT is encrypted after issuance through `ICwtIssuer.Encrypt`, and the CWT parameters own their collections.
- [ADR-1683](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1683-the-cose-and-cwt-parameters-and-options-own-their-collections-and-an-anchored-chain-builds-from-the-policy-it-checks.md):
  the COSE and CWT parameters and options own their collections, and an anchored chain builds from the policy it
  checks.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
