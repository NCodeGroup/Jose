# 1662. A status list outage is answered with 503 by the Bearer and DPoP schemes

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1624, 1651

## Context

[ADR-1651](1651-a-tokens-status-is-read-through-a-resolver-the-caller-supplies-and-a-status-list-counts-only-when-its-token-verifies-and-its-sub-equals-the-uri.md)
decision 7 names `status_list_unavailable` an outage, as `replay_cache_unavailable` is: the token's status wasn't
checked, and the token fails closed. It leaves the `Bearer` scheme answering it as
[ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)
decision 2 answers any failed token, with 401 and `error="invalid_token"`, and says that a 503 takes a record that
amends ADR-1624.

[ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md)
decision 6 answers `replay_cache_unavailable` with 503 and a problem details body whose `code` is the failure's code,
never 401 or 403, as
[project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md)
decision 2 answers a failed correctness store, so a store outage neither signs a client out nor reads as a bad token.
A status list is such a store: a revoked token must not pass while it can't be read.

## Decision

**The `Bearer` and `DPoP` schemes answer a token that fails with `status_list_unavailable` with 503 and a problem
details body whose `code` is `status_list_unavailable`, as they answer `replay_cache_unavailable`.**

1. **The answer.** 503, no `WWW-Authenticate`, and the `application/problem+json` body of ADR-1624 decision 4, whose
   `code` is `status_list_unavailable`; `OnChallenge` sees that status first, as it sees every answer.
2. **One rule for every outage.** The schemes answer a failure as an outage when its exception is a
   `DiscoveryException` at any depth, or its code is `replay_cache_unavailable`, `nonce_service_unavailable` or
   `status_list_unavailable`.
3. **Amends.** This record amends ADR-1624 decisions 2 and 4, as ADR-1630 decision 9 does for a replay cache, and
   ADR-1651 decision 7, whose 401 it replaces.

## Options considered

- **(a) 401 with `error="invalid_token"`, as ADR-1651 decision 7 leaves it.** Rejected: a client that refreshes its
  token on a 401 gets the same answer while the list is out of reach, and a host can't tell an outage from a bad token
  by its status.
- **(b) 503, as for the replay cache.** Chosen.

## Consequences

- A host whose status lists can't be read answers 503 with a code, which its readiness and its alerts can watch.
- Smell: an outage code of the product that a scheme answers with 401.

## References

- ADR-1624 and ADR-1651 (amended), ADR-1630 and project-template ADR-0144, linked above
- `src/NCode.Jwt.AspNetCore/Authentication/KeySourceOutage.cs`
- [#224](https://github.com/NCodeGroup/Jose/issues/224) (this decision)
