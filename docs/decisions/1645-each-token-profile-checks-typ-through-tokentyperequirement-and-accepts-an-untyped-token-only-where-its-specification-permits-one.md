# 1645. Each token profile checks typ through TokenTypeRequirement, and accepts an untyped token only where its specification permits one

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

`TokenTypeRequirement` holds `ValidTokenTypes`; its handler reads `typ` from the JWS header, which for a Nested JWT is
the inner JWT's, matches it by RFC 7515 §4.1.9 through `JoseTokenTypes.Normalize`, so the `application/` prefix is
optional and case is ignored, and fails a missing or other `typ` with `invalid_token_type`.

RFC 8725 §3.11 recommends explicit typing where one kind of JWT can be taken for another, and puts the type on the
inner JWT of a Nested JWT; §3.12 asks that the rules of the kinds one issuer issues exclude each other. Each profile's
specification, read on 2026-12-13:

- RFC 9068 §2.1 and §4: an access token MUST carry `at+jwt`, and a resource server MUST reject any other value.
- RFC 9701 §5 and §8.1: the response's `typ` is `token-introspection+jwt`, which keeps it from passing as an access
  token.
- RFC 8417 §2.3: a SET MAY carry `secevent+jwt`, and MUST where it could be confused with other kinds of JWT.
- Back-Channel Logout §2.4 and §4.1: `logout+jwt` is RECOMMENDED, and requiring it breaks most existing deployments.
- RFC 9101 §4 and §10.8: a request object is `oauth-authz-req+jwt`, some deployments use `application/jwt`, and
  requiring the type breaks most existing deployments.
- RFC 10070, updating RFC 7523 §3.2: a client assertion SHOULD carry `client-authentication+jwt`, and a server
  rejecting one without it is NOT RECOMMENDED.
- OpenID Connect Core 1.0 incorporating errata set 2 and JARM define no `typ` for an ID token or a response JWT.

## Decision

**Every profile checks `typ` with `TokenTypeRequirement`, which takes a `RequireTokenType` property, `true` by
default: a profile requires its type where the specification does, lets the caller allow an untyped token where the
specification warns that requiring the type breaks deployments, and, with no type of its own, accepts no `typ` or
`JWT` and refuses every other type.**

1. **Matching.** A type matches by RFC 7515 §4.1.9 on the inner JWT, as the handler matches it, so `at+jwt`,
   `application/at+jwt` and `AT+JWT` are one type, and a missing or other type fails with `invalid_token_type`.
2. **`RequireTokenType`.** `TokenTypeRequirement` takes the property `bool RequireTokenType { get; init; } = true`,
   which its handler reads. When it is `false`, a token without `typ` satisfies the requirement; a token with one
   still matches `ValidTokenTypes`.
3. **The types.**

   | Profile | The builder writes | Validation accepts |
   | --- | --- | --- |
   | JWT access token | `at+jwt` | `at+jwt` only |
   | JWT introspection response | `token-introspection+jwt` | that type only |
   | Security event token | `secevent+jwt` | that type only |
   | Logout token | `logout+jwt` | that type; with `AllowUntypedToken`, also no `typ` or `JWT` |
   | Request object | `oauth-authz-req+jwt` | that type; with `AllowUntypedToken`, also no `typ` or `JWT` |
   | Client assertion | `client-authentication+jwt` | that type, no `typ` or `JWT`; that type only when `AllowUntypedToken` is `false` |
   | ID token | no builder | no `typ` or `JWT` |
   | Authorization response | `JWT` | no `typ` or `JWT` |

4. **`AllowUntypedToken`.** The options of the logout token, request object and client assertion profiles have
   `AllowUntypedToken`, `false` by default for the first two and `true` for client assertions, as RFC 10070 advises;
   when it is `true`, the profile adds `JWT` to `ValidTokenTypes` and sets `RequireTokenType` to `false`. The other
   profiles have no such option.
5. **`JWT` is untyped.** RFC 7519 §5.1's `JWT` names a JWT of any kind, so a token typed `JWT` declares no profile.
6. **Constants.** `JoseTokenTypes` holds `at+jwt`, `token-introspection+jwt`, `secevent+jwt`, `logout+jwt` and
   `oauth-authz-req+jwt` as constants, and the client assertion profile adds `client-authentication+jwt` to it as
   `ClientAuthenticationJwt`.

## Options considered

- **(a) Always require the profile's type.** Rejected for logout tokens, request objects and client assertions: their
  specifications say it breaks most deployments, and RFC 10070 advises against it.
- **(b) No `typ` check where the specification requires none.** Rejected: an ID token or JARM validation would accept
  a token typed as another kind, such as `logout+jwt`, which RFC 8725 §3.12 asks the rules to exclude.
- **(c) A requirement of its own for "absent or one of these types".** Rejected: it repeats `TokenTypeRequirement`'s
  matching, which one `init` property extends.
- **(d) Untyped logout tokens and request objects accepted by default.** Rejected: explicit typing is what both
  specifications recommend, and the product's defaults are the stricter policy
  ([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md));
  a caller opts out for a peer that sends none.
- **(e) `TokenTypeRequirement` with `RequireTokenType`, and each profile's type as its specification asks.** Chosen.

## Consequences

- A typed token of one profile fails another's validation with `invalid_token_type`, so an ID token presented as a
  JWT access token is refused by its type, as RFC 9068 §5 intends.
- `TokenTypeRequirement` and its handler carry the `RequireTokenType` property, and a requirement that leaves it
  `true` is judged by `ValidTokenTypes` alone.
- An untyped logout token is not told from an ID token by its type, since an ID token carries none (RFC 8417 §4.1);
  the ID token profile's `nonce` rule refuses one where the caller sent a `nonce`, which a logout token never
  carries.
- A caller whose provider sends untyped logout tokens sets `AllowUntypedToken`, and the profile's `events` and
  prohibited `nonce` rules stay its defense.
- Smell: a profile that skips `TokenTypeRequirement`, or one that accepts an untyped token its specification
  requires a type of.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — defaults that are never unsafe
- [ADR-1641](1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md):
  The token profiles cover eight kinds of OAuth and OpenID Connect JWT and leave out every endpoint and transport
  — the profiles
- [ADR-1644](1644-the-token-profiles-reuse-each-jwt-failure-code-whose-meaning-is-the-same-and-add-eleven-codes-to-the-open-set.md):
  The token profiles reuse each JWT failure code whose meaning is the same and add eleven codes to the open set
  — `invalid_token_type`
- RFC 7515 §4.1.9, RFC 7519 §5.1, RFC 8725 §3.11 and §3.12, RFC 9068, RFC 9701, RFC 8417, RFC 9101 and RFC 10070
  (rfc-editor.org, read 2026-12-13)
- OpenID Connect Back-Channel Logout 1.0 incorporating errata set 1 §2.4 and §4.1 (openid.net, read 2026-12-13)
- `src/NCode.Jwt.Abstractions/Validation/Requirements/TokenTypeRequirement.cs`,
  `src/NCode.Jwt/Validation/Handlers/TokenTypeRequirementHandler.cs` and
  `src/NCode.Jose.Abstractions/JoseTokenTypes.cs`
- [#140](https://github.com/NCodeGroup/Jose/issues/140) (this decision)
