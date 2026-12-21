# 1710. A claim a Nested JWT's JWE header replicates is checked against its payload by a requirement the caller adds

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** NCode Group

## Context

RFC 7519 §5.3 lets a JWT that is a JWE replicate claims of its claims set as header parameters, so a recipient can read
them before it decrypts the token, and says that the recipient SHOULD verify that each replica is identical to its
claim, unless the application defines other processing rules for it. §10.4.1 registers `iss`, `sub` and `aud` as such
header parameters, and other specifications may register other claim names. OpenID Connect Back-Channel Logout 1.0
§2.4 has an encrypted logout token replicate `iss`, which `LogoutTokenBuilder` writes.

[`DefaultJwtValidator`](../../src/NCode.Jwt/Validation/DefaultJwtValidator.cs) checks a Nested JWT's JWE header and
the enclosed JWS
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
[ADR-1697](1697-a-nested-jwts-enclosed-header-is-checked-after-its-jwe-is-decrypted-and-a-discovery-fetch-is-tagged-with-its-document.md))
and reports the JWE header as `DecodedJwt.EncryptionHeader`, but compares no replica with its claim, so a token whose
JWE header names another issuer than its signed payload passes. The validator and its requirements read no replica:
they judge the payload, which the signature covers. A replica misleads only code that reads it, from the token before
it is validated or from `EncryptionHeader` after.

Checking every replica by default refuses tokens that every 1.x release accepts.
[Project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
makes such a change to validation behavior that a consumer can observe a major version, and
[ADR-1703](1703-a-security-fix-ships-as-a-patch-of-the-current-majors-latest-minor-and-of-the-previous-majors-for-180-days-after-the-next-major.md)
decision 4 lets a patch ship one only as a security fix. ADR-1154 has each rule a caller states be a requirement record
that a handler judges.

## Decision

**A claim the JWE header of a Nested JWT replicates is compared with the payload's claim by
`ReplicatedClaimRequirement`, which the caller adds, and `ValidateReplicatedClaims()` adds one for each of `iss`, `sub`
and `aud`.**

1. **The requirement.** `ReplicatedClaimRequirement` in `NCode.Jwt.Abstractions` holds one claim name, which its
   constructor refuses when null or empty, as
   [ADR-1684](1684-a-jwt-requirement-refuses-a-null-or-empty-claim-name-value-or-failure-code-where-it-is-built.md)
   has a requirement refuse one, and a handler of `NCode.Jwt` that `AddJwtLibrary` registers judges it.
2. **Identical.** A JWE header member of the claim's name passes only when the payload carries the claim with an equal
   JSON value, as `JsonElement.DeepEquals` compares them: a string ordinally, and an array element by element in order.
   A replica of a claim the payload lacks fails. A token whose JWE header has no member of the name passes, and so does
   a token that isn't encrypted.
3. **The failure.** A replica that isn't identical fails the token with `invalid_replicated_claim`,
   `JwtValidationFailureCodes.InvalidReplicatedClaim`, and a reason that names the claim and never quotes a value
   ([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)
   decision 6).
4. **The builder.** `ValidateReplicatedClaims()` adds the requirement for `iss`, `sub` and `aud`, the names RFC 7519
   §10.4.1 registers. A claim that another specification registers is checked by adding the requirement with its name:
   the set is open ([ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)).
5. **Opt-in.** A validation checks a replica only when its parameters hold the requirement, and no token profile adds
   it, so a minor version adds the check and no 1.x release refuses a token that an earlier one accepts.

## Options considered

- **(a) The validator compares every replica of `iss`, `sub` and `aud` in every validation.** Rejected: it refuses
  tokens that every 1.x release accepts, which ADR-0136 makes a major version, and an application that defines other
  processing rules for a replica, as RFC 7519 §5.3 allows, could no longer accept its tokens.
- **(b) The same check, shipped in a patch as a security fix.** Rejected: it closes no vulnerability of the validator,
  which reads no replica, so ADR-1703 decision 4 doesn't apply.
- **(c) One requirement that checks `iss`, `sub` and `aud` and no other claim.** Rejected: RFC 7519 §5.3 lets other
  specifications register other names, and a closed list needs a release for each.
- **(d) The codes `invalid_issuer`, `invalid_subject` and `invalid_audience`.** Rejected: each says a payload claim
  isn't the value the caller expects, while a replica that differs is a fault between the token's two copies, and one
  code tells the caller which check failed.
- **(e) A requirement per claim, which `ValidateReplicatedClaims()` adds for the registered names (chosen).** The
  caller states the check, as ADR-1154 has every rule stated, and a later specification's name needs no release.

## Consequences

- An application that reads a replica, such as one that routes an encrypted token by its JWE header's `iss` before it
  decrypts it, adds `ValidateReplicatedClaims()`, so a token whose replica isn't its claim fails.
- A token profile, such as `ValidateLogoutToken`, adds no such requirement; a caller adds it beside the profile.
- Whether a major version checks replicas by default is a decision of its own.
- Smell: code other than the handler that compares a JWE header member with a payload claim, or a token profile that
  adds the requirement within a major version.

## References

- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) §5.3 and §10.4.1 (rfc-editor.org, read 2026-12-21)
- OpenID Connect Back-Channel Logout 1.0 incorporating errata set 1, §2.4 (openid.net, read 2026-12-21)
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — requirements and handlers
- [ADR-1697](1697-a-nested-jwts-enclosed-header-is-checked-after-its-jwe-is-decrypted-and-a-discovery-fetch-is-tagged-with-its-document.md):
  A Nested JWT's enclosed header is checked after its JWE is decrypted, and a discovery fetch is tagged with its
  document — the checks of a Nested JWT's headers
- [project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
  — a change to observable validation behavior is a major version, and
  [ADR-1703](1703-a-security-fix-ships-as-a-patch-of-the-current-majors-latest-minor-and-of-the-previous-majors-for-180-days-after-the-next-major.md):
  A security fix ships as a patch of the current major's latest minor, and of the previous major's for 180 days after
  the next major — decision 4
- [ADR-1684](1684-a-jwt-requirement-refuses-a-null-or-empty-claim-name-value-or-failure-code-where-it-is-built.md):
  A JWT requirement refuses a null or empty claim name, value or failure code where it is built
  — the constructor
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md):
  A JWT validation failure carries a machine-readable code set where the failure is detected — the reason
- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md): Vocabularies are open unless provably closed
  — the claim names
- [src/NCode.Jwt/Validation/Handlers/ReplicatedClaimRequirementHandler.cs](../../src/NCode.Jwt/Validation/Handlers/ReplicatedClaimRequirementHandler.cs)
- [#478](https://github.com/NCodeGroup/Jose/issues/478) (this decision)
