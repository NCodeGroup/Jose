# 1651. A token's status is read through a resolver the caller supplies, and a status list counts only when its token verifies and its sub equals the URI

- **Status:** Accepted (amended by 1663, 1676, 1732)
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

Draft 21 of the Token Status List
([ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md))
gets a status list token by an HTTP GET of the referenced token's `uri`, with `Accept` naming its media type, unless
the parties distribute it another way (§8.1); the token's `exp` and `ttl` come before HTTP caching headers (§8.2).
§8.3 validates the referenced token first and fetches no list for one that fails; then it validates the list token,
checks that its `sub` equals the `uri`, decompresses the list and reads the status at `idx`, and a failure of any
step leaves the token's status unknown. §11.3 resolves the list token's key as the referenced token's is resolved,
and §12.3 notes that a fetch tells the status provider which list a relying party checks.

A caller states a JWT's whole policy (ADR-1154). Only `NCode.Jose.Discovery` makes HTTP calls (ADR-1614 decision 7),
from sources configured when the host starts (ADR-1618 decision 1), cached by `Cache-Control` (ADR-1616). A replay
cache that can't answer fails the validation closed with a code a host answers with 503 (ADR-1630), and the replay
handler runs last (ADR-1629 decision 7). ADR-1649 places the types and ADR-1650 decides the list's format.

## Decision

**A JWT's status is checked by `TokenStatusRequirement`, which reads the token's `status.status_list`, gets the
status list token from the `IStatusListTokenResolver` it carries, reads it under the caller's validation parameters,
and lets the token pass only when that list token verifies, its `sub` equals the `uri` and the status at `idx` is one
the requirement accepts, `VALID` alone by default; the caller supplies the resolver, and the product ships no HTTP
one.**

1. **The resolver.** `IStatusListTokenResolver` has one member, `ResolveAsync(string uri, string mediaType,
   CancellationToken cancellationToken)`, which returns `ValueTask<ReadOnlyMemory<byte>>`. `mediaType` is
   `application/statuslist+jwt` or `application/statuslist+cwt`. It answers the token's bytes as received, the
   compact serialization of a JWT or the binary CWT, or throws: it never answers an empty or a substitute token.
2. **Who supplies it.** The caller, on the requirement or on a read's parameters; the product registers none and
   ships no HTTP resolver. A host's resolver sends a GET with `Accept` naming the media type (§8.1), may cache as §13.7
   says within its own bounds, and keeps the address floor of ADR-1615 for a `uri` it doesn't serve itself, though
   the `uri` comes from a token whose signature verified.
3. **A list token is read only verified.** A read validates a JWT list token through `IJwtValidator` under
   `ValidateStatusListToken` and the caller's `JwtValidationParameters`, whose keys, signature algorithms and issuers
   it states, and a CWT one through `ICwtValidator` with `TokenType` `application/statuslist+cwt`. Its `sub` must
   equal the reference's `uri` by ordinal comparison of the unescaped strings, with no normalization, else
   `invalid_subject` (ADR-1644), as ADR-1618 decision 3 compares an `issuer`. Only then is the list decompressed.
4. **The requirement.** `TokenStatusRequirement` carries the resolver, the list token's `JwtValidationParameters`,
   `AcceptedStatuses`, `TokenStatuses.Valid` alone by default, and `MaxDecompressedSizeBytes`; a missing resolver or
   parameters, an empty `AcceptedStatuses` or a limit below 1 is refused before the token is read. Its handler runs
   after every other handler but the replay handler, and does nothing once a requirement has failed, so a token that
   fails its own rules fetches no list (§8.3) and a revoked token takes no replay entry. A token without
   `status.status_list` fails it: a caller who adds the requirement requires a status.
5. **The SD-JWT verifier.** The requirement goes on the issuer-signed JWT's parameters (ADR-1405 decision 3); the
   SD-JWT VC profile keeps `status` out of every disclosure, so the requirement reads it from the signed payload, and
   draft 28 §2.2.2.3 makes its list a JWT. Whether the profile adds the requirement unasked is #147's.
6. **The codes.** Added to `JwtValidationFailureCodes`, and to `CwtValidationFailureCodes` where a CWT read reports
   them, with one string each:

   | Code | Reported when |
   | --- | --- |
   | `invalid_status_reference` | no `status.status_list`, an `idx` that isn't a non-negative whole number, or a `uri` that isn't a string |
   | `status_list_unavailable` | the resolver threw, other than for the caller's cancellation; its exception is the inner one |
   | `status_list_rejected` | the list token failed its read; the read's exception, with its own code, is the inner one |
   | `token_revoked` | the status is `INVALID` and the requirement doesn't accept it |
   | `token_suspended` | the status is `SUSPENDED` and the requirement doesn't accept it |
   | `token_status_refused` | any other status the requirement doesn't accept |

   A read reports the validator's own codes, such as `invalid_signature`, `expired` and `invalid_token_type`,
   `invalid_subject`, and ADR-1650's `invalid_status_list`, `status_list_too_large` and
   `status_index_out_of_range`; the requirement reports `status_index_out_of_range` as the read does.
7. **An outage.** `status_list_unavailable` is an outage, as `replay_cache_unavailable` is. The bearer scheme answers
   it as ADR-1624 decision 2 answers any failed token; a 503, as ADR-1630 gives, takes a record that amends ADR-1624.

## Options considered

- **(a) An HTTP resolver in `NCode.Jose.Discovery`.** Rejected for #148: its sources are configured per address when
  the host starts while a list's `uri` comes from each token, and its cache follows `Cache-Control` where §8.2 puts
  `exp` and `ttl` first; a later record can add one there behind this interface.
- **(b) An HTTP resolver in `NCode.Jwt` or `NCode.Cwt`.** Rejected: ADR-1614 decision 7 keeps HTTP out of them.
- **(c) A resolver that `AddJwtLibrary()` registers as a service.** Rejected: there is no default to register, and a
  policy that checks a status names where its lists come from, as it names its keys.
- **(d) Trusting a list fetched over HTTPS without its signature.** Rejected: §8.3 step 3 and §11 make the token's
  signature the list's protection.
- **(e) Checking the status before the token's own rules.** Rejected: §8.3 orders them.
- **(f) A requirement that carries the caller's resolver and verifies the list before it reads it.** Chosen.

## Consequences

- A host that checks statuses writes its resolver, such as one over `IHttpClientFactory` with a cache bounded by
  `ttl` and `exp`.
- Each check of a token resolves its list, and the status provider learns which list, not which token (§12.3).
- Smell: a status read from an unvalidated list token, a normalized `sub`, or a resolver that answers an empty token.

## References

- [draft-ietf-oauth-status-list-21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html), read on
  2026-12-13
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — the caller's stated policy
- [ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md):
  Remote key sets and provider metadata are the package pair NCode.Jose.Discovery, which fetches through
  IHttpClientFactory
  — the discovery package
- [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md):
  A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503
  and
  [ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md)
  — answering an outage
- [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md):
  A replay key is a hash of the issuer and jti, or of the key thumbprint and jti, kept until the token or proof is last
  accepted
  — the replay handler runs last
- [ADR-1644](1644-the-token-profiles-reuse-each-jwt-failure-code-whose-meaning-is-the-same-and-add-eleven-codes-to-the-open-set.md):
  The token profiles reuse each JWT failure code whose meaning is the same and add eleven codes to the open set
  — reusing a failure code
- [#146](https://github.com/NCodeGroup/Jose/issues/146) (this decision)
