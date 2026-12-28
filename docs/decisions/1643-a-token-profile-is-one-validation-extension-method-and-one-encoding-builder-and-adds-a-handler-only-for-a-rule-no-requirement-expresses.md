# 1643. A token profile is one validation extension method and one encoding builder, and adds a handler only for a rule no requirement expresses

- **Status:** Accepted (amended by 1685, 1718, 1729)
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

`JwtValidationParameters` carries the keys, the algorithm lists, two delegates and `Requirements`, a list of data-only
records that registered handlers judge. The builders of `JwtValidationParametersExtensions` only append records, and
`ValidateTokenLifeTime` captures `ClockSkew` when called
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)).
The records express a `typ` allow-list (`TokenTypeRequirement`), a claim that holds one of a set of values
(`ClaimValueRequirement`, with a `FailureCode` of its own), the lifetime rules (`TokenLifetimeRequirement`), a signing
certificate's validity, replay (`TokenReplayRequirement`) and a delegate (`AssertionRequirement`). ADR-1154 rejects a
validation built of closures, which are opaque to whoever reads the parameters, and an assertion that returns `false`
fails with `assertion_failed` unless it names a code first
([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)).

`JwtEncodingParameters` has only `init` properties: `TokenType` (`JWT` by default), `EnsureTokenLifetime`,
`AddKeyIdHeader`, the credentials, `Issuer`, `Audience`, `IssuedAt`, `NotBefore`, `Expires`, `SubjectClaims` and the
extra claims; the caller encodes it with `IJwtEncoder.EncodeAsync`.

Some rules of the profiles of
[ADR-1641](1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md)
no record expresses: a claim that must be present whatever its value (RFC 9068 §2.2), a claim that must be absent
(`nonce` in a logout token), `azp`, `auth_time` against `max_age`, `at_hash` and `c_hash`, and an `events` object.
[ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
decision 4 refuses bearer options whose `ValidSignatureAlgorithms` is null or empty, and RFC 8725 §3.1 has a recipient
check the algorithm.

## Decision

**A profile is one extension method on `JwtValidationParameters` that appends requirement records and, where the
profile issues its token, one builder that creates its `JwtEncodingParameters`; it composes the existing records
wherever one expresses a rule, and a rule none expresses gets a record and a handler of its own, named for the rule.**

1. **Names.** In `NCode.Jwt.Profiles`
   ([ADR-1642](1642-the-token-profiles-live-in-the-ncode-jwt-package-pair-their-entry-points-in-the-namespace-ncode-jwt-profiles.md)):

   | Profile | Validation method | Builder |
   | --- | --- | --- |
   | JWT access token | `ValidateAccessToken` | `AccessTokenBuilder` |
   | JWT introspection response | `ValidateIntrospectionResponse` | `IntrospectionResponseBuilder` |
   | ID token | `ValidateIdToken` | none |
   | Client assertion | `ValidateClientAssertion` | `ClientAssertionBuilder` |
   | Security event token | `ValidateSecurityEventToken` | `SecurityEventTokenBuilder` |
   | Logout token | `ValidateLogoutToken` | `LogoutTokenBuilder` |
   | Request object | `ValidateRequestObject` | `RequestObjectBuilder` |
   | Authorization response | `ValidateAuthorizationResponse` | `AuthorizationResponseBuilder` |

2. **Inputs.** The method takes the values the specification has the validating party know, such as the issuer and
   its client identifier or audience, as parameters, and the optional ones, such as an expected `nonce` or a maximum
   lifetime, through an overload with an `Action<TOptions>`, as `ValidateTokenLifeTime` takes
   `ValidateTokenLifeTimeOptions`. It throws `ArgumentException` for a required value that is null or empty, and for
   parameters whose `ValidSignatureAlgorithms` is null or empty, so the caller states the algorithms first.
3. **Only requirements.** The method appends to `Requirements` and changes no other member of the parameters: no key,
   algorithm list, delegate or property bag entry. It captures `ClockSkew` when called.
4. **Composition first.** `typ` is a `TokenTypeRequirement`; `iss`, `aud` and a claim that must equal a known value,
   such as `sub`, `client_id`, `nonce` or `acr`, are `ClaimValueRequirement`s, through `ValidateIssuer` and
   `ValidateAudience` or with the profile's `FailureCode`; `exp`, `iat`, `nbf` and a maximum lifetime are a
   `TokenLifetimeRequirement` through `ValidateTokenLifeTime`.
5. **A rule of its own.** A rule no record expresses is a sealed record in `NCode.Jwt.Validation` with an internal
   handler in `NCode.Jwt`, named for the rule, such as a required claim or a prohibited claim, never for a profile, so
   two profiles share it and a caller can add it alone. A profile never uses an `AssertionRequirement`, never
   registers a second handler for a record that has one, and never wraps or replaces `IJwtValidator`.
6. **The builder.** A builder is a sealed class whose constructor takes the required claims and the signing
   credentials, whose settable properties take the optional claims and the encryption credentials, and whose
   `Build()` returns a `JwtEncodingParameters` with `TokenType` set to the profile's type, the required claims set and
   `EnsureTokenLifetime` `false` for a token that carries no `exp`. It throws `ArgumentException` for a required value
   that is null or empty. No profile has an encoder of its own.
7. **Readers.** A profile that exposes a validated token's values, such as the scopes of `scope`, the events of
   `events` or a JARM response's parameters, does so through extension members on `DecodedJwt`, which only a
   successful validation returns.

## Options considered

- **(a) A profile as data that the validator reads, as `SdJwtProfile` is.** Rejected: it is a second way to state
  rules, read by a second code path beside the requirements.
- **(b) A validator per profile, such as an `IAccessTokenValidator`.** Rejected: eight services that wrap one, each
  with parameters to keep in step with `JwtValidationParameters`.
- **(c) The rules as `AssertionRequirement` delegates.** Rejected: opaque, and failing with `assertion_failed`.
- **(d) One handler per profile that judges all of its rules.** Rejected: a rule two profiles share would be judged
  twice over, and a caller could not add one rule alone.
- **(e) A static factory method per profile for encoding.** Rejected: up to a dozen parameters each, and an overload
  for every optional claim.
- **(f) A `JwtEncodingParameters` subclass per profile.** Rejected: the encoder reads the base class's properties, so
  each subclass would copy its claims into the extra claims or the encoder would know every profile.
- **(g) One extension method and one builder per profile, composing records.** Chosen.

## Consequences

- A validation under a profile is inspectable: its requirements are records a caller can read, log or add to, such
  as the replay requirement.
- A caller that needs a rule the profile lacks appends a requirement after the profile's method; one that needs fewer
  rules composes the records itself.
- A caller sets `ValidSignatureAlgorithms` before it calls a profile's method.
- Smell: a profile that sets a key or an algorithm list, a requirement named for a profile, or a profile rule in a
  delegate.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — requirements and handlers
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md): A JWT
  validation failure carries a machine-readable code set where the failure is detected
  — the failure code of an assertion
- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the
  Authorization header
  — a stated algorithm policy
- [ADR-1641](1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md):
  The token profiles cover eight kinds of OAuth and OpenID Connect JWT and leave out every endpoint and transport
  and
  [ADR-1642](1642-the-token-profiles-live-in-the-ncode-jwt-package-pair-their-entry-points-in-the-namespace-ncode-jwt-profiles.md)
  — the profiles and their packages
- RFC 8725 §3.1, RFC 9068 §2.2 (rfc-editor.org, read 2026-12-13)
- `src/NCode.Jwt.Abstractions/Validation/JwtValidationParametersExtensions.cs` and
  `src/NCode.Jwt.Abstractions/Encoding/JwtEncodingParameters.cs`
- [#140](https://github.com/NCodeGroup/Jose/issues/140) (this decision)
