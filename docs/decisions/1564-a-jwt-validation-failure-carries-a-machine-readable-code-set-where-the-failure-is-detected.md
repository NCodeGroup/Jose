# 1564. A JWT validation failure carries a machine-readable code set where the failure is detected

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

[project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) gives a failure that
callers act on a stable, snake_case machine-readable code, set where the failure is detected and passed through by the
layers above. This record applies it to JWT validation.

Issuer, audience, token type and lifetime are checked inside `IJwtValidator`, as requirements that registered handlers
judge
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)).
A handler's failure is text, and the validator joins every failure into one `JwtValidationException`, so a caller that
must tell one failure from another needs an identity it can read. Without one it matches the text, which changes with
wording, or re-checks `iss`, `aud` or `exp` itself, which duplicates the validator's requirements and drifts from them.

This record holds the JWT decisions of
[NCodeGroup/identity ADR-1278](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1278-token-validation-failures-carry-a-machine-readable-code-set-where-the-failure-is-detected.md)
(decisions 2 to 5, and the JWT half of decisions 1 and 9), read at `v0.7.4` on 2026-12-05.

## Decision

**A JWT validation failure carries a machine-readable `FailureCode` from `JwtValidationFailureCodes`, set where the
failure is detected.** The general rule is project-template ADR-0111's; this record fixes the vocabulary and where each
code is set.

1. **An open string vocabulary.** `JwtValidationFailureCodes` is a `public static class` of `public const string`
   names, never an enum, and codes are compared ordinally
   ([ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)). A custom handler passes a code of its own.
2. **The codes.** `JwtValidationFailureCodes` is in `NCode.Jwt.Abstractions`, namespace `NCode.Jwt.Validation`:

   | Constant | Value | Reported when |
   | --- | --- | --- |
   | `InvalidToken` | `invalid_token` | the token is malformed or structurally unacceptable; the default |
   | `AlgorithmNotPermitted` | `algorithm_not_permitted` | an algorithm is outside the allow-list, or `alg` is `none` |
   | `KeyNotFound` | `key_not_found` | no candidate key exists to verify or decrypt with |
   | `InvalidSignature` | `invalid_signature` | no candidate key verified the signature |
   | `DecryptionFailed` | `decryption_failed` | no candidate key decrypted the token |
   | `InvalidClaim` | `invalid_claim` | a claim-value requirement failed (its default code) |
   | `InvalidIssuer` | `invalid_issuer` | the `iss` requirement (`ValidateIssuer`) failed |
   | `InvalidAudience` | `invalid_audience` | the `aud` requirement (`ValidateAudience`) failed |
   | `InvalidTokenType` | `invalid_token_type` | the `typ` header is missing or not allowed |
   | `Expired` | `expired` | `exp` has passed, beyond the clock skew |
   | `NotYetValid` | `not_yet_valid` | `nbf` or `iat` is in the future, beyond the clock skew |
   | `InvalidLifetime` | `invalid_lifetime` | a lifetime claim is malformed, missing or out of order, or too long |
   | `InvalidCertificate` | `invalid_certificate` | the signing certificate is outside its validity |
   | `AssertionFailed` | `assertion_failed` | an assertion requirement returned `false` |

3. **`JwtValidationContext.Fail(string failureCode, string reason)` records the code with the reason.** It refuses a
   null or empty code. The context keeps the first recorded code in `FailureCode`, `HasFailed` is
   `FailureCode is not null`, and the validator joins every reason into the exception's message.
4. **The exceptions carry the code.** `JwtValidationException.FailureCode` is an `init` property that defaults to
   `invalid_token`. `JwtDecodeException` defaults to `invalid_signature` and `JwtSecretKeyNotFoundException` to
   `key_not_found`; the validator sets `decryption_failed` when no candidate key decrypts the token, and
   `algorithm_not_permitted` for an algorithm outside an allow-list and for `alg` `none`.
   `JwtValidationResult.FailureCode` returns the exception's code, `invalid_token` for any other exception, and `null`
   when the token is valid, so the fallback lives in one place.
5. **A requirement declares its code; nothing is inferred from a claim name.** `ClaimValueRequirement.FailureCode` is
   `init` and defaults to `invalid_claim`; `ValidateIssuer` sets `invalid_issuer` and `ValidateAudience` sets
   `invalid_audience`. An assertion that wants its own code calls `Fail(code, reason)` before it returns `false`, and
   that first code is the one the context keeps.
6. **Reasons are for people and never carry the token.** A reason passed to `Fail` and the message of a
   `JwtValidationException` the validator throws say in words what failed and never contain the token. Code acts on
   `FailureCode`, never on a reason or a message.

## Options considered

- **An enum of failure kinds.** Rejected: the vocabulary is open, and a custom handler names a code of its own
  (ADR-1554).
- **Callers re-check `iss`, `aud` and `exp`.** Rejected: it duplicates the requirements the validator judges and drifts
  from them.
- **A code inferred from the claim a requirement names.** Rejected: a requirement on any claim would need a table of
  claim names, and a custom requirement would have none.
- **Codes set at the failure and carried on the exception and the result (chosen).**

## Consequences

- A caller maps `FailureCode` to its own names and logs the reason. A layer with its own vocabulary aliases the codes
  it shares and passes the rest through, as project-template ADR-0111 decision 4 says, and the CWT validator's
  `CwtValidationFailureCodes` uses these strings where the meaning is the same
  ([ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md)).
- A custom handler names a code for every failure, and an assertion names its own code by calling `Fail` before it
  returns `false`.
- The `JwtDecodeException` that the validator throws when no candidate key verifies or decrypts a token lists the
  token, the keys it tried and their exceptions in its message, against decision 6.
- Smell: code that branches on a failure's text, an enum of failure kinds, or a failure's text that contains the token.

## References

- [NCodeGroup/identity ADR-1278](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1278-token-validation-failures-carry-a-machine-readable-code-set-where-the-failure-is-detected.md)
  — decisions 2 to 5 and the JWT half of 1 and 9, split from it
- [project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) — failures carry a
  machine-readable code
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)
  — requirements and handlers
- [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md) — the
  CWT validator's codes
- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) — open vocabularies
- `src/NCode.Jwt.Abstractions/Validation/JwtValidationFailureCodes.cs`,
  `src/NCode.Jwt.Abstractions/Validation/JwtValidationContext.cs`,
  `src/NCode.Jwt.Abstractions/Validation/JwtValidationResult.cs`
- `src/NCode.Jwt.Abstractions/Validation/Exceptions/JwtValidationException.cs`,
  `src/NCode.Jwt.Abstractions/Validation/Requirements/ClaimValueRequirement.cs`
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs`
- [#17](https://github.com/NCodeGroup/Jose/issues/17) (this decision)
