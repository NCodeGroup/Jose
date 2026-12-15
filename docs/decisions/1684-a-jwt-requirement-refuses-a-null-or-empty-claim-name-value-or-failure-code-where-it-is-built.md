# 1684. A JWT requirement refuses a null or empty claim name, value or failure code where it is built

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** NCode Group

## Context

[ADR-1671](1671-a-jwt-policy-no-token-can-pass-is-refused-by-its-builders-by-the-validator-before-it-reads-a-token-and-by-the-aspnet-core-schemes-at-start.md)
refuses a JWT policy no token can pass where it is written, and
[ADR-1682](1682-trustedaudiencerequirement-refuses-an-empty-set-or-a-null-or-empty-audience-and-a-start-failure-lists-only-the-algorithms-a-list-can-name.md)
has `TrustedAudienceRequirement` refuse an empty set and a null or empty audience in its constructor, as
`TokenTypeRequirement`, `ClaimValueRequirement`, `AnyRequiredClaimRequirement` and `SecurityEventsRequirement` refuse
theirs: `AddRequirement` adds a requirement built by hand as it is given, so a requirement's own constructor is the one
place that checks every requirement.

A requirement that holds one string can hold one that no token can match. A `RequiredClaimRequirement` or
`ProhibitedClaimRequirement` with an empty claim name names no claim a payload carries, an `AuthorizedPartyRequirement`
with an empty client identifier fails every token that carries `azp`, a `TokenHashRequirement` with an empty claim
name fails every token unless its claim is optional, and one with an empty value covers no access token or code, which
the ID token profile refuses. A null or empty failure code throws from `JwtValidationContext.Fail`, which refuses one,
while a token is judged, far from where the requirement was built. A positional record checks nothing in its primary
constructor, and its properties are `init`-only, so `with` sets a value that no constructor sees.

## Decision

**`AuthorizedPartyRequirement`, `RequiredClaimRequirement`, `ProhibitedClaimRequirement` and `TokenHashRequirement`
refuse a null or empty string where they are built, and keep each value in a get-only property.**

1. **The constructors.** Each record has a constructor of its own instead of a primary one, which throws
   `ArgumentNullException` for a null string and `ArgumentException` for an empty one, through
   `ArgumentException.ThrowIfNullOrEmpty`, naming its parameter: `authorizedParty`, `claimName`, `value` and
   `failureCode`, as `ClaimValueRequirement` names `claimName`.
2. **The properties.** `AuthorizedParty`, `ClaimName`, `Value` and `FailureCode` are get-only, so no `with` changes
   a checked value, and the records have no `Deconstruct`. The optional `ValueKind` and `RequireClaim` stay `init`
   properties, as the C# conventions keep optional inputs.
3. **Only null and empty.** A claim name is any JSON member name, and the failure codes are an open set
   ([ADR-1644](1644-the-token-profiles-reuse-each-jwt-failure-code-whose-meaning-is-the-same-and-add-eleven-codes-to-the-open-set.md)),
   so no other value is refused.

## Options considered

- **(a) Leave the values to the token profiles.** Rejected: the profiles check their own arguments, while a requirement
  built by hand reaches the validator unchecked.
- **(b) Keep the positional records and check each value in its `init` accessor.** Rejected: it checks a `with` too,
  but keeps a shape no sibling has, and an exception names the property, such as `ClaimName`, not a constructor
  parameter.
- **(c) A constructor that checks each value and get-only properties.** Chosen: the shape of `ClaimValueRequirement`
  and `TrustedAudienceRequirement`.

## Consequences

- A hand-built requirement that names no claim, holds no value or fails without a code throws where it is built.
- Smell: a requirement whose constructor keeps a string no token can match, or a property a `with` can change without
  a check.

## References

- ADR-1671, ADR-1682 and ADR-1644, linked above
- [#298](https://github.com/NCodeGroup/Jose/issues/298) (this decision)
