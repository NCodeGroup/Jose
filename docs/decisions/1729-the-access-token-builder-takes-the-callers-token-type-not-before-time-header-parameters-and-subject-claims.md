# 1729. The access token builder takes the caller's token type, not-before time, header parameters and subject claims

- **Status:** Accepted
- **Date:** 2026-12-28
- **Deciders:** NCode Group
- **Amends:** 1643, 1685

## Context

ADR-1643 decision 6 has a builder set `TokenType` to its profile's type and write the claims the profile requires,
and ADR-1685 decision 2 keeps `TokenType` and `EnsureTokenLifetime` the profile's and gives no builder encryption
header parameters. An OpenID provider that shapes its own access tokens, with its own `typ`, no `nbf`, its own header
parameters and the subject's claims as `Claim` values, needs those settings, and without them builds
`JwtEncodingParameters` by hand.

## Decision

**`AccessTokenBuilder` keeps the RFC 9068 token by default and lets the caller shape it.**

1. **The token type.** `TokenType` is `at+jwt` by default; another value sets the `typ` header, and an empty one
   throws `ArgumentException`.
2. **The not-before time.** `NotBefore` is the issue time by default; `null` writes no `nbf`. `Build()` throws
   `InvalidOperationException` when it isn't earlier than the expiry, and sets `EnsureTokenLifetime` `false`, since the
   builder has checked the lifetime.
3. **The header parameters.** `ExtraEncryptionHeaderClaims` adds parameters to the encryption header, as
   `ExtraSignatureHeaderClaims` does to the signature header.
4. **The subject claims.** `SubjectClaims` takes `Claim` values, which the issuer writes as `JwtEncodingParameters`
   does, two of one type as a JSON array.
5. **The claims the builder writes.** `Build()` throws `InvalidOperationException`, naming the claim, when the
   subject or extra payload claims hold `iss`, `sub`, `aud`, `iat`, `exp`, `jti` or `client_id`, or a claim whose
   property is set, such as `nbf` while `NotBefore` is set, `scope` while `Scopes` is set, or `status` while
   `StatusListReference` is set. A claim whose property is unset is the caller's.

This amends ADR-1643 decision 6, under which a builder's token type is its profile's alone. It amends ADR-1685
decision 2 for `AccessTokenBuilder`, whose caller sets `TokenType` and `ExtraEncryptionHeaderClaims`, and whose
`Build()` sets `EnsureTokenLifetime` `false`.

## Options considered

- **Shape the access token builder (chosen).** The defaults keep the RFC 9068 token, and a provider shapes its token
  with the builder that writes and checks the required claims.
- **A new builder for a caller-shaped token.** It would repeat the access token's required claims and checks.
- **No change.** Each provider builds `JwtEncodingParameters` by hand and checks the claims itself.

## Consequences

- A token whose `typ` isn't `at+jwt` fails `ValidateAccessToken`; a resource server that takes it validates it with
  its own requirements.
- An extra or subject claim whose property is unset, such as `scope` with no `Scopes` or `nbf` with no `NotBefore`, is
  written as the caller gives it.

## References

- [ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md),
  *A token profile is one validation extension method and one encoding builder, and adds a handler only for a rule no
  requirement expresses*, which this record amends.
- [ADR-1685](1685-the-token-profile-builders-share-a-base-that-takes-the-encoders-signature-header-and-status-settings.md),
  *The token profile builders share a base that takes the encoder's signature header and status settings*, which this
  record amends.
- RFC 9068 §2.1 and §2.2.
- [#576](https://github.com/NCodeGroup/Jose/issues/576).
