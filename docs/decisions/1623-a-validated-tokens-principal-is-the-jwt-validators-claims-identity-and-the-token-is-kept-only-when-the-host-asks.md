# 1623. A validated token's principal is the JWT validator's claims identity, and the token is kept only when the host asks

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

`JwtValidationResult.GetClaimsIdentityAsync` returns the identity of a valid token, made by the parameters'
`CreateClaimsIdentityAsync` or, when that is null, by `IClaimsIdentityFactory` with the parameters'
`AuthenticationType`, `NameClaimType` and `RoleClaimType` (`src/NCode.Jwt/Validation/DefaultJwtValidator.cs`); the
factory keeps each claim's JWT name, types its value by its JSON
([ADR-1122](1122-jwt-claim-values-map-to-and-from-json-by-their-declared-type-alone.md)), and takes each claim's issuer
from `iss`. `JwtValidationResult` also carries `DecodedJwt`, `FailureCode` and `Exception`.

Microsoft's `JwtBearerOptions` sets `SaveToken` `true` and `MapInboundClaims` from
`JwtSecurityTokenHandler.DefaultMapInboundClaims`, which renames claim types such as `sub`; `JwtBearerEvents` has
`OnMessageReceived`, `OnTokenValidated`, `OnAuthenticationFailed`, `OnChallenge` and `OnForbidden`
(`src/Security/Authentication/JwtBearer/src/JwtBearerOptions.cs` and `JwtBearerEvents.cs`, `dotnet/aspnetcore` branch
`release/10.0`, read 2026-12-12). `AuthenticationProperties.StoreTokens` keeps tokens on a ticket's properties and
`HttpContext.GetTokenAsync` reads them; a sign-in to another scheme, such as a cookie, can store those properties.

Any party in possession of a bearer token can use it (RFC 6750 §1.2), and
[project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
keeps such secrets out of logs.

## Decision

**A valid token's principal is the claims identity the JWT validator makes, with its claims under their JWT names; the
ticket keeps the token only when `SaveToken` is set; and five events let a host take part.**

1. **The principal.** `GetClaimsIdentityAsync` of the validation result, wrapped in a `ClaimsPrincipal` and an
   `AuthenticationTicket` under the scheme's name. A host that maps claims its own way sets
   `ValidationParameters.CreateClaimsIdentityAsync`.
2. **JWT names.** Claim types are the token's member names, such as `sub` and `scope`, typed as ADR-1122 says; no claim
   type is renamed, and the scheme's `ClaimsIssuer` is not used, since each claim's issuer is the token's `iss`.
3. **The token kept on request.** `JwtAuthenticationOptions.SaveToken`, `false` by default; when `true`, the ticket's
   properties keep the token as `access_token` through `StoreTokens`, for `GetTokenAsync`.
4. **The events of `JwtAuthenticationEvents`.** A host sets `Events`, or sets `EventsType` to a type it registers as a
   service. `JwtAuthenticationEvents` is the scheme's own hook object, one per scheme, not a strategy collection
   ([ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md)
   decision 2): the handler base reads one `Events`, and several contributors changing one principal or one answer are
   a seam that ADR-1552 decision 3 starts with a record of its own.
   - `OnMessageReceived` (`JwtMessageReceivedContext`) supplies the token or ends with no result or a failure, never a
     success ([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
     decision 7).
   - `OnTokenValidated` (`JwtTokenValidatedContext`) sees the principal and the `JwtValidationResult`, and may replace
     the principal or fail it.
   - `OnAuthenticationFailed` (`JwtAuthenticationFailedContext`) sees the failure's `FailureCode` and exception and
     can't turn it into a success.
   - `OnChallenge` (`JwtChallengeContext`) and `OnForbidden` (`JwtForbiddenContext`) shape the answers of
     [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md).
5. **Every request validates.** No validated token or principal is cached between requests; keys are cached where they
   come from, such as a key set source
   ([ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)).

## Options considered

- **(a) `SaveToken` `true`, as Microsoft's default.** Rejected: the token would ride on properties that a sign-in to
  another scheme can store, and few hosts read it.
- **(b) Claim types renamed to `ClaimTypes` URIs.** Rejected: ADR-1122 keeps one mapping for every claim set, and a
  renamed claim reads differently from the token's own member.
- **(c) A principal built by the handler.** Rejected: a second mapping beside `IClaimsIdentityFactory`.
- **(d) An `OnAuthenticationFailed` that can succeed.** Rejected: a host's event would then pass a token the validator
  refused.
- **(e) Events as a strategy collection.** Rejected: the handler base reads one `Events`, and several contributors
  to one principal or one answer need an order that no rule here gives (ADR-1552 decision 3).
- **(f) The validator's identity, the token kept on request, and five events.** Chosen.

## Consequences

- A host reads `sub` as `sub`; one that forwards the token sets `SaveToken`.
- Smell: a claim type the package renames, a token stored without `SaveToken`, or an event that turns a failure into a
  success.

## References

- [ADR-1122](1122-jwt-claim-values-map-to-and-from-json-by-their-declared-type-alone.md) — JWT claim values map to and
  from JSON by their declared type alone
- [ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md): Behavior is a
  service or a strategy collection, and the product has no mediator seam
  — behavior is a service or a strategy collection
- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an
  unknown kid
  — a fetched document is cached within fixed bounds
- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the
  Authorization header
  — the scheme and where its token is read
- [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md):
  A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503
  — challenges
- [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  — secrets are never logged
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs`
- `src/Security/Authentication/JwtBearer/src/JwtBearerOptions.cs` and `JwtBearerEvents.cs` (`dotnet/aspnetcore` branch
  `release/10.0`, read 2026-12-12)
- RFC 6750 §1.2 (bearer tokens)
- [#125](https://github.com/NCodeGroup/Jose/issues/125) (this decision)
