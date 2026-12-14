# 1666. A CWT's status is checked by the CWT validator after every other rule, through the check its parameters carry

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group

## Context

Draft 21 of the Token Status List
([ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md))
puts a CWT's reference in its `status` claim, key 65535: a map whose `status_list` member is a map of an unsigned `idx`
and a text `uri` (§6.3). §8.3 checks it as it checks a JWT's: the token's own rules first, no list fetched for a token
that fails them, then the list token verified, its `sub` compared with the `uri` and the status read at `idx`.

[ADR-1651](1651-a-tokens-status-is-read-through-a-resolver-the-caller-supplies-and-a-status-list-counts-only-when-its-token-verifies-and-its-sub-equals-the-uri.md)
checks a JWT's status through `TokenStatusRequirement`, a requirement of the JWT validator. The CWT validator has no
requirements: it applies fixed rules under the policy `CwtValidationParameters` states
([ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md)).
`ICwtStatusListTokenService` reads a CWT list token through `ICwtValidator`, and the CWT form stays in the NCode.Cwt
pair
([ADR-1649](1649-the-sd-jwt-vc-profile-stays-in-ncode-jwt-sdjwt-and-the-token-status-list-spans-ncode-jose-abstractions-ncode-jwt-and-ncode-cwt.md)).

## Decision

**`CwtValidationParameters.TokenStatusCheck` states a `CwtTokenStatusCheck`, and the CWT validator, once every other
rule has passed, reads the token's `status_list` reference, gets the list token from the check's resolver as
`application/statuslist+cwt`, reads it as `ICwtStatusListTokenService` does and accepts the token only when its status
is one the check accepts, `VALID` alone by default.**

1. **The check.** `CwtTokenStatusCheck` carries the resolver, the list token's `CwtValidationParameters`,
   `AcceptedStatuses` and `MaxDecompressedSizeBytes`, with the defaults and refusals of `TokenStatusRequirement`
   (ADR-1651 decision 4). Its constructor refuses list parameters whose `TokenType` isn't `application/statuslist+cwt`
   or that set a check of their own, and the validator refuses list parameters it would refuse for any token before it
   reads the token.
2. **The order.** The check runs last, after the required claims. A token without a `status` claim, or whose claim
   isn't a map of text keys with a `status_list` map of an unsigned `idx` that fits 64 bits and a non-empty text `uri`,
   fails with `invalid_status_reference`.
3. **One read.** A CWT's list is a CWT: the resolver is asked for `application/statuslist+cwt`, and the answer is read
   by the one read `ICwtStatusListTokenService` uses, which takes the validator as an argument, so no service depends
   on itself.
4. **The codes.** `CwtValidationFailureCodes` adds `invalid_status_reference`, `status_list_unavailable`,
   `status_list_rejected`, `token_revoked`, `token_suspended` and `token_status_refused`, with the strings of
   `JwtValidationFailureCodes`, and an index past the list fails with `status_index_out_of_range`.
   `CwtValidationResult.Exception` carries the cause: the resolver's exception for `status_list_unavailable`, and the
   read's `StatusListException`, with its own code, for `status_list_rejected`.

## Options considered

- **(a) Requirements for the CWT validator, as the JWT validator has.** Rejected: one optional rule doesn't justify a
  second extension model, and ADR-1410 states a CWT's policy as parameters.
- **(b) A service the caller runs after the validation.** Rejected: a caller can skip it or run it on a token that
  failed, against §8.3's order.
- **(c) A JWT list for a CWT.** Rejected: the NCode.Cwt pair doesn't reference the NCode.Jwt pair (ADR-1649).
- **(d) A check the parameters carry, which the validator runs last.** Chosen.

## Consequences

- A CWT and a JWT check a status under the same rules and report the same codes.
- Smell: a CWT status read outside the validator's check, or a check that runs before the token's own rules.

## References

- ADR-1410, ADR-1648, ADR-1649 and ADR-1651, linked above
- [draft-ietf-oauth-status-list-21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html) §6.3 and §8.3,
  read on 2026-12-14
- [#223](https://github.com/NCodeGroup/Jose/issues/223) (this decision)
