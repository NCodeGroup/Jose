# 1682. TrustedAudienceRequirement refuses an empty set or a null or empty audience, and a start failure lists only the algorithms a list can name

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1671

## Context

[ADR-1641](1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md)
decision 3 has an ID token's `aud` hold the caller's client identifier and only the audiences the caller names as
trusted, which `TrustedAudienceRequirement` checks against its `TrustedAudiences`. An empty set of audiences fails
every token as `invalid_audience`, since a missing `aud` fails and every audience a token names is untrusted, and an
empty audience trusts an `aud` of `""`.
[ADR-1671](1671-a-jwt-policy-no-token-can-pass-is-refused-by-its-builders-by-the-validator-before-it-reads-a-token-and-by-the-aspnet-core-schemes-at-start.md)
refuses a JWT policy no token can pass where it is written. Its decision 3 has `ClaimValueRequirement` and
`TokenTypeRequirement` refuse an empty set; `TokenTypeRequirement`, `AnyRequiredClaimRequirement` and
`SecurityEventsRequirement` refuse a null or empty value and `ClaimValueRequirement` a null one, each checking the one
copy of the caller's collection it keeps. The ID token and logout token profiles refuse a null or empty entry in their
`TrustedAudiences` option, while `AddRequirement` adds a requirement built by hand as it is given, so a requirement's
own constructor is the one place that checks every set it is built with.

ADR-1671 decision 4 has the `Bearer` and `DPoP` schemes' start failure for an unregistered algorithm list the
registered algorithms of the list's kind. The no-compression algorithm is registered, and its code,
`AlgorithmCodes.Compression.None`, is empty, a name the same validator refuses in a list as "a null or empty
compression algorithm": a failure that listed it would offer a name its own scheme refuses. A JWE without a `zip`
header is uncompressed and always accepted (`JwtValidationParameters.ValidCompressionAlgorithms`), so no list needs
that name.
[ADR-1661](1661-a-dpop-proofs-htu-carries-no-userinfo-the-dpop-schemes-proof-algorithms-are-registered-asymmetric-ones-and-a-503-carries-no-challenge.md)
decision 3's failure for a proof algorithm lists only the ones `ProofAlgorithms` accepts.

## Decision

**`TrustedAudienceRequirement` refuses an empty set and a null or empty audience, as its siblings refuse theirs, and a
start failure lists only the registered algorithms its list can name.**

1. **The requirement.** The constructor reads `trustedAudiences` once into a copy and throws `ArgumentException` naming
   `trustedAudiences`, "No trusted audience is given." when the copy is empty and "A trusted audience is null or
   empty." when it holds a null or empty audience, before it keeps the copy as `TrustedAudiences`. ADR-1671 decision
   3's empty sets take it in.
2. **The list.** The start failure for an unregistered algorithm lists the registered algorithms of the list's kind
   whose code is neither null nor empty, the names the list accepts, ordered as `FormatAlgorithmCodes` orders them. The
   no-compression algorithm stays registered and is never listed: with the default algorithms, the compression failure
   lists `[DEF]`.
3. **Amends.** ADR-1671 decision 3, which names the requirements that refuse an empty set, and its decision 4, which
   says what the failure lists.

## Options considered

- **(a) Leave the audiences to the profiles.** Rejected: a requirement built by hand keeps a set no token can pass,
  which ADR-1671 refuses where it is written.
- **(b) Refuse a null or empty audience and accept an empty set.** Rejected: an empty set fails every token, the policy
  ADR-1671 refuses, as `ClaimValueRequirement` and `TokenTypeRequirement` refuse theirs.
- **(c) List the no-compression algorithm under a name of its own, such as `(none)`.** Rejected: the list says what to
  set, no list can name it, and a JWE without `zip` needs none.
- **(d) Leave empty codes out in `FormatAlgorithmCodes`.** Rejected: the formatter lists the codes it is given, and
  which codes a list accepts is its caller's rule, as the `DPoP` failure's list of asymmetric algorithms shows.
- **(e) Refuse the audiences where they are written and list only the names a list accepts.** Chosen.

## Consequences

- A hand-built `TrustedAudienceRequirement` that no token can pass, or that trusts an empty audience, throws where it is
  built, and a start failure offers only names its scheme accepts.
- Smell: a requirement whose constructor keeps a value no token can carry, or a failure that lists a name the same
  check refuses.

## References

- ADR-1671 (amended), ADR-1661 and ADR-1641 decision 3
- [#287](https://github.com/NCodeGroup/Jose/issues/287) and [#288](https://github.com/NCodeGroup/Jose/issues/288)
  (this decision)
