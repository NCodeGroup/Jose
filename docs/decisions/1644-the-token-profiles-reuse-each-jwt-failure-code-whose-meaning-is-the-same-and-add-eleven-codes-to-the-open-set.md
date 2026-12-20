# 1644. The token profiles reuse each JWT failure code whose meaning is the same and add eleven codes to the open set

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

A JWT validation failure carries a code from `JwtValidationFailureCodes`, an open set of `public const string` names
compared ordinally; a requirement declares its code, `ClaimValueRequirement` through its `FailureCode`, and the
context keeps the first code recorded
([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md),
[ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)). A layer with a vocabulary of its own uses the same
string where the meaning is the same: `SdJwtVerificationFailureCodes` has `invalid_nonce` and `missing_required_claim`.

The rules of
[ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md)
include checks no code names, such as a missing `sub`, a `nonce` in a logout token, `azp`, `auth_time` and the token
hashes, and the stories #141 to #145 tell each rule's failure apart by its code. Each protocol answers a failure with
an error of its own: `invalid_token` for a resource server (RFC 9068 §4), `invalid_client` for client authentication
(RFC 7523 §3.2) and HTTP 400 for a logout token (Back-Channel Logout §2.6), as the bearer scheme answers the codes
([ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)).

## Decision

**A profile fails with an existing code wherever its meaning is the same, and with one of eleven codes added to
`JwtValidationFailureCodes` for the rest; the set stays open, and no profile maps a code to a protocol's error.**

1. **Reused.** `invalid_token_type` for `typ`, `invalid_issuer`, `invalid_audience`, `expired`, `not_yet_valid`,
   `invalid_lifetime` for a missing `exp` or `iat` or a lifetime past the maximum, `algorithm_not_permitted`, and
   `invalid_claim` for a profile's claim of the wrong JSON type, such as a `token_introspection` that is not an object.
2. **Added.**

   | Constant | Value | Reported when |
   | --- | --- | --- |
   | `MissingRequiredClaim` | `missing_required_claim` | a claim the profile requires is absent, such as an access token's `sub`, `client_id` or `jti`, or both `sub` and `sid` of a logout token |
   | `ProhibitedClaim` | `prohibited_claim` | a claim the profile forbids is present, such as `nonce` in a logout token |
   | `InvalidSubject` | `invalid_subject` | `sub` is not the expected value, such as a client assertion's that is not the client identifier |
   | `InvalidClientId` | `invalid_client_id` | `client_id` is not the expected value, such as a request object's |
   | `InvalidAuthorizedParty` | `invalid_authorized_party` | an ID token's `azp` is present and is not the client identifier |
   | `InvalidNonce` | `invalid_nonce` | an ID token's `nonce` is missing or is not the value the caller sent |
   | `InvalidAuthTime` | `invalid_auth_time` | an ID token's `auth_time` is missing, or older than the `max_age` the caller sent allows |
   | `InvalidAcr` | `invalid_acr` | an ID token's `acr` is missing or is not one the caller accepts |
   | `InvalidAccessTokenHash` | `invalid_at_hash` | `at_hash` does not match the access token the caller supplies, or is missing where the caller requires it |
   | `InvalidCodeHash` | `invalid_c_hash` | `c_hash` does not match the authorization code the caller supplies, or is missing where the caller requires it |
   | `InvalidEvents` | `invalid_events` | `events` is missing, is not an object, is empty, or lacks the event the profile requires |

3. **Shared strings.** `invalid_nonce` and `missing_required_claim` are the strings `SdJwtVerificationFailureCodes`
   uses for the same meaning.
4. **Set where detected.** Each code is the one the requirement that checks the rule declares: a
   `ClaimValueRequirement` through its `FailureCode`, and a record of a profile's own through its handler's `Fail`.
5. **Open.** A caller's requirement passes codes of its own, and a profile rule that none of these codes names adds
   one under the same rules, in the record that decides the rule.
6. **No protocol mapping.** A profile reports the code; the caller answers with its protocol's error.

## Options considered

- **(a) A codes class per profile.** Rejected: an issuer, audience or lifetime failure would have two names, and a
  requirement two profiles share would belong to neither class.
- **(b) Every profile failure as `invalid_claim`.** Rejected: a caller could tell a wrong `nonce` from a missing
  `sub` only by the reason's text.
- **(c) A code per profile and rule, such as `logout_token_nonce_present`.** Rejected: a rule two profiles share
  would have two codes.
- **(d) The protocol's own error, such as `invalid_client`.** Rejected: one requirement would fail differently under
  each protocol, and the protocol errors are coarser than the rules.
- **(e) Reused codes, eleven added codes and the caller's mapping.** Chosen.

## Consequences

- Each rule of a profile has a test whose token breaks only that rule and fails with the rule's code.
- A token that breaks two rules reports the first code recorded, so a test breaks one rule at a time.
- Smell: an added code whose meaning an existing one has, a code named for a profile, or a profile rule that fails
  with `assertion_failed`.

## References

- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) — open vocabularies
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) —
  JWT failure codes
- [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md):
  A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503
  — the bearer scheme's answer to a code
- [ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md):
  A token profile is one validation extension method and one encoding builder, and adds a handler only for a rule no
  requirement expresses
  — the profiles' requirements
- RFC 9068 §4, RFC 7523 §3.2 (rfc-editor.org, read 2026-12-13); OpenID Connect Back-Channel Logout 1.0 §2.6
  (openid.net, read 2026-12-13)
- `src/NCode.Jwt.Abstractions/Validation/JwtValidationFailureCodes.cs` and
  `src/NCode.Jwt.SdJwt/Verification/SdJwtVerificationFailureCodes.cs`
- [#140](https://github.com/NCodeGroup/Jose/issues/140) (this decision)
