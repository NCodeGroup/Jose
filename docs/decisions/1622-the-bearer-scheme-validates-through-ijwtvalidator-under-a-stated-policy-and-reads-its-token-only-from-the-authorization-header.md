# 1622. The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the Authorization header

- **Status:** Accepted (amended by 1634, 1659, 1660, 1671)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

An ASP.NET Core scheme is an `AuthenticationHandler<TOptions>` whose options derive from `AuthenticationSchemeOptions`,
registered with `AuthenticationBuilder.AddScheme<TOptions, THandler>`
(`src/Security/Authentication/Core/src/AuthenticationBuilder.cs`, `dotnet/aspnetcore` branch `release/10.0`, read
2026-12-12). Microsoft's handler registers with `AddJwtBearer` under the scheme name `Bearer`, runs `OnMessageReceived`
first, which can supply the token, then reads the `Authorization` header when it starts with `Bearer ` in any case,
trims the rest, and answers no result for an empty token
(`src/Security/Authentication/JwtBearer/src/JwtBearerHandler.cs`, `dotnet/aspnetcore` branch `release/10.0`, read
2026-12-12).

RFC 6750 §2 defines three ways to send a bearer token, and a client MUST NOT use more than one; §2.1 writes the header
as `credentials = "Bearer" 1*SP b64token`, which a resource server MUST support; a resource server MAY support §2.2,
the form body; §2.3, the `access_token` query parameter, SHOULD NOT be used, since the URL is likely logged. RFC 9700
§4.3.2: clients MUST NOT pass access tokens in a URI query parameter. RFC 9110 §11.1: an auth-scheme is compared
case-insensitively.

`JwtValidationParameters` accepts any registered signature algorithm but `none` while `ValidSignatureAlgorithms` is
null, and the validator checks `exp` only through a `TokenLifetimeRequirement`, which `ValidateTokenLifeTime()` adds
with `RequireExpirationTime` `true`; `ValidateIssuer(...)` and `ValidateAudience(...)` add a payload
`ClaimValueRequirement` for `iss` and for `aud` (`src/NCode.Jwt.Abstractions/Validation/`).
[ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)
has a caller at a trust boundary state its policy. RFC 8725 §3.1 verifies the algorithm, §3.8 the issuer and §3.9 the
audience; RFC 9068 §4 has a resource server check `iss`, `aud`, `exp` and the algorithm.

[ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)
decision 4 proves a second prerequisite with that library's `IServiceBuilder<…>` as a required parameter.

The scheme lives in `NCode.Jwt.AspNetCore`, the opt-in package of
[ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md).

## Decision

**`AddJwtAuthentication` registers the scheme `Bearer` of `NCode.Jwt.AspNetCore`, whose options carry the
`JwtValidationParameters` that `IJwtValidator` validates each token under, refused at start unless they state the
algorithms, issuer, audience and lifetime; the token comes only from one `Authorization: Bearer` header, or from the
host's `OnMessageReceived`.**

1. **Names.** `JwtAuthenticationDefaults.AuthenticationScheme` is `Bearer`; the options are `JwtAuthenticationOptions`,
   derived from `AuthenticationSchemeOptions`; the handler is the internal sealed `JwtAuthenticationHandler`; the events
   are `JwtAuthenticationEvents`
   ([ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md)).
   No name is one of Microsoft's JwtBearer names, so a host can import both namespaces.
2. **Registration.**
   `AddJwtAuthentication(this AuthenticationBuilder builder, IServiceBuilder<JwtLibrary> jwtLibrary,
   Action<JwtAuthenticationOptions> configureOptions)`,
   and an overload with `string authenticationScheme` before `configureOptions`; each returns the
   `AuthenticationBuilder`, and `jwtLibrary` is the witness that `AddJwtLibrary()` ran. A host writes the two calls
   below, where `jwt` is what `AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary()` returned:

   ```csharp
   var jwt = services.AddSecretsLibrary().AddJoseLibrary().AddJwtLibrary();
   services.AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme).AddJwtAuthentication(jwt, options => ...);
   ```

3. **Options.** `ValidationParameters`, a `JwtValidationParameters` the options create and never null; `SaveToken`
   (ADR-1623); and the `Events` and `EventsType` of `AuthenticationSchemeOptions`. The handler calls
   `IJwtValidator.ValidateAsync(token, ValidationParameters, HttpContext.RequestAborted)`.
4. **A stated policy.** The options validator, registered with `ValidateOnStart()`, refuses options whose
   `ValidSignatureAlgorithms` is null or empty, or whose `Requirements` lack a `TokenLifetimeRequirement` with
   `RequireExpirationTime` `true`, a payload `ClaimValueRequirement` for `iss` or one for `aud`; its message names the
   scheme and what is missing.
5. **One header.** The token is the `b64token` of exactly one `Authorization` value whose auth-scheme is `Bearer`, in
   any case, followed by one or more spaces. No `Authorization` header, or another scheme such as `DPoP` or `Basic`, is
   no result, so another scheme can answer. Two or more `Authorization` values, or `Bearer` without a `b64token`, is a
   failure that
   [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)
   answers with `invalid_request`.
6. **No body, no query.** The handler reads no form body and no `access_token` query parameter, so a token never comes
   from a URL that a log or a `Referer` keeps.
7. **The hook.** `OnMessageReceived` runs before the header is read; a host that must take a token elsewhere, such as
   from a WebSocket's query string on a path of its own, sets the context's `Token`, and the header is then not read. It
   can also end the authentication with no result or a failure, never a success, so no request is authenticated
   without `IJwtValidator`.

## Options considered

- **(a) Microsoft's names, `AddJwtBearer` and `JwtBearerOptions`.** Rejected: a host that imports both namespaces gets
  ambiguous calls to types of another shape.
- **(b) The parameters' defaults, with no policy checked.** Rejected: the scheme is a trust boundary (ADR-1154), and
  without a `TokenLifetimeRequirement` an expired token passes.
- **(c) The form body and the query too, as RFC 6750 allows.** Rejected: RFC 9700 forbids the query to clients, and the
  body means reading the form of every request.
- **(d) No result for a malformed `Bearer` header, as Microsoft's handler answers.** Rejected: RFC 6750 §3.1 answers a
  malformed request with `invalid_request`, and no result hides a client's error behind another scheme's challenge.
- **(e) `Bearer` from one header, under a policy checked at start.** Chosen.

## Consequences

- A host that states no algorithms, issuer, audience or lifetime fails to start; a host that reads a token from a query
  string does so in `OnMessageReceived`, for the paths it chooses.
- Smell: a token the package reads from a query or a body, a scheme registered without the witness, or a policy check
  skipped.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — JWTs are validated under the caller's stated policy
- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — registration proves every prerequisite through marker builders
- [ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md):
  ASP.NET Core support is the opt-in package NCode.Jwt.AspNetCore, the only package that references ASP.NET Core
  — the package
- [ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md):
  A validated token's principal is the JWT validator's claims identity, and the token is kept only when the host asks
  — the result and the events
- [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md):
  A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503
  — challenges
- `src/Security/Authentication/Core/src/AuthenticationBuilder.cs` (`dotnet/aspnetcore` branch `release/10.0`, read
  2026-12-12)
- `src/Security/Authentication/JwtBearer/src/JwtBearerHandler.cs` (`dotnet/aspnetcore` branch `release/10.0`, read
  2026-12-12)
- `src/NCode.Jwt.Abstractions/Validation/`
- RFC 6750 §2 and §3.1 (bearer tokens)
- RFC 8725 §3.1, §3.8 and §3.9 (JWT best practices)
- RFC 9068 §4 (JWT access tokens)
- RFC 9110 §11.1 (authentication schemes)
- RFC 9700 §4.3.2 (OAuth 2.0 security best current practice)
- [#125](https://github.com/NCodeGroup/Jose/issues/125) (this decision)
