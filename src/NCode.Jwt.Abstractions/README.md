<!-- template:package-header -->
# NCode.Jwt.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jwt.Abstractions%2FNCode.Jwt.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jwt.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of the NCode.Jose product's JWT library: `IJwtIssuer` and `JwtIssuanceParameters`, `IJwtValidator` with
`JwtValidationParameters`, its requirements (`TokenLifetimeRequirement`, `TokenTypeRequirement`,
`ClaimValueRequirement`, `RequiredClaimRequirement` and others) and `IJwtValidationHandler`, the decoded token
(`DecodedJwt`, `UnverifiedJwt`), the validation result and failure codes, and the `JwtLibrary` marker. The token
profiles of `NCode.Jwt.Profiles` issue and validate a JWT access token (RFC 9068) with `AccessTokenBuilder` and
`ValidateAccessToken`, whose `GetScopes()` reads its scopes, and a JWT introspection response (RFC 9701) with
`IntrospectionResponseBuilder` and `ValidateIntrospectionResponse`, and `ValidateIdToken` validates an OpenID Connect ID
token (OpenID Connect Core 1.0 §3.1.3.7). `ClientAssertionBuilder` and `ValidateClientAssertion` create and validate a
JWT client assertion (RFC 7523 as RFC 10070 updates it), which a client sends with the `client_assertion_type`
`ClientAssertionTypes.JwtBearer`.

For JWT-secured authorization, `RequestObjectBuilder` and `ValidateRequestObject` create and validate a request object
(RFC 9101), `AuthorizationResponseBuilder` and `ValidateAuthorizationResponse` a JWT-secured authorization response
(JARM), and `GetCode()`, `GetState()` and the other readers of `AuthorizationParameterClaimExtensions` read their
parameters, whose names `AuthorizationParameterNames` holds.

For security events, `SecurityEventTokenBuilder` and `ValidateSecurityEventToken` issue and validate a security event
token (RFC 8417, with RFC 9493's `sub_id`), whose events `TryGetSecurityEvent` reads by their type, and
`LogoutTokenBuilder` and `ValidateLogoutToken` an OpenID Connect back-channel logout token, through
`SecurityEventsRequirement`, `AnyRequiredClaimRequirement` and `ProhibitedClaimRequirement`, which refuses a claim a
token must not carry.

For the Token Status List, `StatusListTokenBuilder` and `ValidateStatusListToken` issue and validate a status list token
in JWT form and `IJwtStatusListTokenReader` reads its list, and `ValidateTokenStatus` adds `TokenStatusRequirement`,
which refuses a token whose status in its list isn't accepted.

For a key from an `x5c` certificate chain, `UseX509CertificateChain` takes the key through an `IX509ChainKeyResolver`
once the chain builds to the trust anchors you name, `X509ChainIssuer` holds the end-entity certificate's subject and
URI names that the resolver records, and `X509ChainIssuerRequirement`, which `UseX509CertificateChain` adds, binds the
token's `iss` to one of those names. An issuer writes the chain into `x5c` by setting `IncludeCertificateChain` on
`JwtIssuanceParameters` or on a profile's builder, and signing with a key made from its certificate. Each builder
derives from `JwtProfileBuilder`, whose `AddKeyIdHeader`, `IncludeCertificateChain`, `ExtraSignatureHeaderClaims`
and `StatusListReference` set the signature header and the `status` claim of the token it builds.

## Registration

The package holds contracts only and registers nothing: `AddJwtLibrary()` from `NCode.Jwt` registers their
implementations. `UseValidationKeys`, `UseDecryptionKeys` and `AddRequirement` build the parameters of one validation.

## Experimental APIs

The Token Status List follows an Internet-Draft, so its APIs here carry `[Experimental("NCJEXP0002")]`:
`StatusListTokenBuilder`, `StatusListTokenProfileExtensions`, `IJwtStatusListTokenReader`, `TokenStatusRequirement`,
`StatusListTokenRequirement`, `ValidateTokenStatus`, the `StatusListReference` of `JwtIssuanceParameters` and of
`JwtProfileBuilder`, and the status failure codes of `JwtValidationFailureCodes`, such as `TokenStatusRefused`.

The compiler reports an error where code uses an experimental API until that code's project suppresses its ID, such as
with `<NoWarn>$(NoWarn);NCJEXP0001;NCJEXP0002</NoWarn>` in the project file, and a minor release may change or
remove it
([ADR-1689](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)).

## Related Packages

- `NCode.Jwt` is the implementation.
- `NCode.Jose.Abstractions` holds the JOSE contracts these build on.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1154](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens by requirements and handlers under the caller's stated policy.
- [ADR-1643](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md):
  a token profile is one validation extension method and one encoding builder.
- [ADR-1677](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1677-the-x5c-key-resolver-is-a-service-of-the-jwt-library-that-addjwtlibrary-registers.md):
  the x5c key resolver is a service of the JWT library that AddJwtLibrary registers.
- [ADR-1681](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1681-the-jose-serializer-writes-a-jwss-x5c-from-its-signing-keys-certificates-when-the-signatures-options-ask.md):
  the JOSE serializer writes a JWS's x5c from its signing key's certificates when the signature's options ask.
- [ADR-1685](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1685-the-token-profile-builders-share-a-base-that-takes-the-encoders-signature-header-and-status-settings.md):
  the token profile builders share a base that takes the encoder's signature header and status settings.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
