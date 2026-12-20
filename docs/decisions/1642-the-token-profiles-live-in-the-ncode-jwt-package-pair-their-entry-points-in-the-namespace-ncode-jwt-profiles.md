# 1642. The token profiles live in the NCode.Jwt package pair, their entry points in the namespace NCode.Jwt.Profiles

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

[ADR-1641](1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md)
sets the eight token profiles, each a set of rules over the JWT validator and defaults for the JWT encoder.

`NCode.Jwt.Abstractions` holds the JWT contracts, the requirement records, the fluent builders and
`JwtValidationFailureCodes`, in the namespaces `NCode.Jwt.Encoding`, `NCode.Jwt.Validation` and `NCode.Jwt.Claims`.
`NCode.Jwt` holds the handlers, which `AddJwtLibrary()` registers, and a consumer that only validates references only
the abstractions
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)).
A requirement that no registered handler judges stays pending, and `DefaultJwtValidator` fails the token.

[ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
decision 1 puts a capability's contracts, data, pure checks and builders in its `.Abstractions` package, and decision
4 makes an opt-in package of one that adds implementations to a capability, such as `NCode.Jwt.SdJwt`, a token format
with an issuer, a holder and a verifier of its own.
[ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
decision 5 makes each folder a sub-namespace under its package's root, and `NCode.Jwt.SdJwt` keeps `SdJwtProfile` in
`NCode.Jwt.SdJwt.Profiles`.

The profiles need nothing beyond what the pair references: claim names in `JoseClaimNames`, `typ` values in
`JoseTokenTypes` and the `at_hash` and `c_hash` computation of `TokenHash`, all in `NCode.Jose.Abstractions`. The
bearer scheme of `NCode.Jwt.AspNetCore` validates under parameters whose requirements include an `iss` and an `aud`
claim requirement
([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
decision 4), as the access token profile's do.

## Decision

**The token profiles live in `NCode.Jwt.Abstractions` and `NCode.Jwt`, with no package of their own: a profile's
entry points are in the namespace `NCode.Jwt.Profiles`, and the requirements and handlers it adds are in
`NCode.Jwt.Validation` beside the others.**

1. **Entry points.** A profile's validation extension method, its encoding builder, its options and the readers of a
   validated token's values are in `NCode.Jwt.Abstractions`, folder `Profiles/`, namespace `NCode.Jwt.Profiles`.
2. **Requirements.** A requirement record a profile adds is in `NCode.Jwt.Abstractions`, folder
   `Validation/Requirements/`, namespace `NCode.Jwt.Validation`, and the codes it fails with are in
   `JwtValidationFailureCodes`: it is named for the rule it checks, so any profile or caller can add it.
3. **Handlers.** The handler of such a requirement is internal to `NCode.Jwt`, folder `Validation/Handlers/`, and
   `AddJwtLibrary()` registers it with the others, so a host validates every profile with no call beyond
   `AddJwtLibrary()`.
4. **Token types.** Each `typ` value a profile writes or accepts is a constant of `JoseTokenTypes`, which holds
   `at+jwt`, `token-introspection+jwt`, `secevent+jwt`, `logout+jwt` and `oauth-authz-req+jwt`; the client assertion
   profile adds `client-authentication+jwt` to it as `ClientAuthenticationJwt`.

## Options considered

- **(a) A package pair of their own, such as `NCode.Jwt.Profiles.Abstractions` and `NCode.Jwt.Profiles`.** Rejected:
  it isolates no dependency, since the profiles need nothing the pair lacks; a host would need a second registration
  call, and one that forgets it has every profile's token refused as pending; and the bearer scheme would need another
  reference to use the access token profile.
- **(b) One opt-in package that holds its own contracts, as `NCode.Jwt.SdJwt` does.** Rejected: a consumer that
  configures a validation under a profile would reference an implementation package, which ADR-1154 spares it, and a
  profile is a policy over the JWT validator, not a token format with services of its own.
- **(c) The entry points in `NCode.Jwt.Validation` and `NCode.Jwt.Encoding`.** Rejected: a profile spans both sides
  and would be split between them, and the namespaces of RFC 7519's own vocabulary would carry eight protocols' types.
- **(d) One namespace per profile, such as `NCode.Jwt.AccessTokens` and `NCode.Jwt.IdTokens`.** Rejected: eight
  namespaces of a few types each, each its own `using`, for type names that carry their profile's name anyway.
- **(e) The pair, with the entry points in `NCode.Jwt.Profiles` and the requirements in `NCode.Jwt.Validation`.**
  Chosen: one `using` brings every profile, as `NCode.Jwt.SdJwt.Profiles` holds SD-JWT's.

## Consequences

- `using NCode.Jwt.Profiles;` brings every profile, and `AddJwtLibrary()` registers every handler the profiles need.
- `NCode.Jwt.Abstractions` and `NCode.Jwt` grow by the profiles' types, which their public API files, the API map and
  the package readmes list.
- The bearer scheme's `ValidationParameters` take the access token profile with no other package.
- Smell: a profile type outside `NCode.Jwt.Profiles`, a requirement named for a profile, a handler a host registers by
  hand to use a profile, or a profile that needs a package the pair doesn't reference, which reopens this decision.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — requirements and handlers, and the abstractions-only consumer
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — package names and namespaces
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — abstractions and implementation pairs, and opt-in packages
- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the
  Authorization header
  — the bearer scheme's stated policy
- [ADR-1641](1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md):
  The token profiles cover eight kinds of OAuth and OpenID Connect JWT and leave out every endpoint and transport
  — the profiles
- `src/NCode.Jwt/DefaultRegistration.cs`, `src/NCode.Jwt/Validation/DefaultJwtValidator.cs`,
  `src/NCode.Jwt.SdJwt/Profiles/SdJwtProfile.cs` and `src/NCode.Jose.Abstractions/JoseTokenTypes.cs`
- [#140](https://github.com/NCodeGroup/Jose/issues/140) (this decision)
