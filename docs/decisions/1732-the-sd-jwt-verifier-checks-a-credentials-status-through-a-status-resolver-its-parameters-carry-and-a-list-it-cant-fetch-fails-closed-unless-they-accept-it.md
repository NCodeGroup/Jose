# 1732. The SD-JWT verifier checks a credential's status through a status resolver its parameters carry, and a list it can't fetch fails closed unless they accept it

- **Status:** Accepted (amended by 1738)
- **Date:** 2026-12-28
- **Deciders:** NCode Group
- **Amends:** 1651

## Context

[ADR-1651](1651-a-tokens-status-is-read-through-a-resolver-the-caller-supplies-and-a-status-list-counts-only-when-its-token-verifies-and-its-sub-equals-the-uri.md)
decision 5 checks an SD-JWT's status only through a `TokenStatusRequirement` the caller adds to the issuer-signed
JWT's parameters, and its decision 7 makes `status_list_unavailable` an outage that fails the token closed, with no
setting that accepts it. The SD-JWT verifier resolves no status of its own: the SD-JWT guide says the SD-JWT VC
profile checks none, so a verifier of credentials must know to add a JWT requirement.

A credential under draft-ietf-oauth-sd-jwt-vc-28 carries its `status` in the issuer-signed payload, and
draft-ietf-oauth-status-list-21 leaves to the relying party how it treats a list it can't fetch. A verifier that
checks credentials offline, or that would rather not refuse every credential while the issuer's list host is down,
needs to accept that case; a revoked credential is another matter, since its list says so.

[ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md)
ships an HTTP `IStatusListTokenResolver` in `NCode.Jose.Discovery` that reaches only public `https` addresses,
follows a bounded number of redirects, reads at most 2 MiB, runs under the discovery timeouts and caches each list
token within its `ttl` and `exp`.

## Decision

**`SdJwtVerificationParameters.StatusCheck` makes the SD-JWT verifier check a credential's status through an
`ISdJwtStatusResolver` after every other rule; a status the check doesn't accept fails the credential, and a status
the resolver can't get fails it closed unless the check's `AcceptUnavailableStatus` is set.**

1. **The check.** `SdJwtStatusCheck` carries the resolver, `AcceptedStatuses`, `VALID` alone by default, and
   `AcceptUnavailableStatus`, `false` by default. It runs once the issuer-signed JWT, the profile, the disclosures
   and the Key Binding JWT pass, so a refused presentation fetches no list. It reads the `status.status_list`
   reference from the issuer-signed payload; a credential without one fails with `invalid_status_reference`, and a
   `status` inside a disclosure is not read.
2. **The seam.** `ISdJwtStatusResolver.ResolveStatusAsync` takes the reference and answers the status, or throws: a
   `StatusListException` when it read a list and refused it or the index is past its end, and any other exception
   when it couldn't get the list. The verifier reports `status_index_out_of_range` for the index,
   `status_list_rejected` for any other `StatusListException`, `status_list_unavailable` for anything else but the
   caller's cancellation, and `token_revoked`, `token_suspended` or `token_status_refused` for a status the check
   doesn't accept: the codes of ADR-1651 decision 6.
3. **The Token Status List resolver.** `SdJwtStatusListResolver` gets the list token from an
   `IStatusListTokenResolver` as `application/statuslist+jwt`, reads it through `IJwtStatusListTokenReader` under
   parameters with `ValidateStatusListToken` applied, within `MaxDecompressedSizeBytes`, and answers the status at
   the index. It builds no HTTP client: the guarded, bounded fetch is ADR-1676's resolver, which
   `AddStatusListTokenResolver()` registers, or one the caller supplies. An empty answer is an outage, and an
   answer that isn't UTF-8 a refused list.
4. **Fail closed, opt out per call.** Without `AcceptUnavailableStatus`, a status the resolver can't get fails the
   credential with `status_list_unavailable`. With it, the credential passes the check. A refused list, an index
   past its end and a refused status never pass under it: they come from a list its issuer signed, not from an
   outage.
5. **The requirement stays.** A `TokenStatusRequirement` on `IssuerJwtParameters` keeps working as before, and still
   can't accept an outage.
6. **Experimental.** The new types and the property carry `NCJEXP0002`, the Token Status List's ID.

This amends ADR-1651 decision 5, under which the JWT requirement was the only way the verifier checked a status,
and decision 7 for the SD-JWT verifier, whose caller may now accept an outage.

## Options considered

- **Keep the requirement on `IssuerJwtParameters` alone.** Rejected: a verifier of credentials then resolves no
  status unless its caller knows to add a JWT requirement, and the requirement can't accept an outage.
- **Let `TokenStatusRequirement` accept an outage too.** Rejected here: it changes every JWT's status check and the
  503 answer of [ADR-1663](1663-a-status-list-outage-is-answered-with-503-by-the-bearer-and-dpop-schemes.md),
  which this decision doesn't need.
- **Check status by default under the SD-JWT VC profile.** Rejected: the verifier would need a resolver and
  list-token keys its parameters don't carry.
- **An HTTP client of its own in `NCode.Jwt.SdJwt`.** Rejected: it would repeat ADR-1676's address checks, redirect
  limit, response cap and cache, and add an HTTP dependency to a package that has none.
- **A seam and a check on the verification parameters, failing closed with a per-call opt-out (chosen).**

## Consequences

- A verifier of credentials states its status policy on the parameters it already passes, and checks it with the
  HTTP resolver or one of its own.
- A caller that sets `AcceptUnavailableStatus` accepts a revoked credential while its list is out of reach, and the
  result doesn't say the status went unchecked.
- Smell: a refused list or status accepted under `AcceptUnavailableStatus`, a list fetched for a presentation
  another rule refused, or an HTTP client in `NCode.Jwt.SdJwt`.

## References

- [ADR-1651](1651-a-tokens-status-is-read-through-a-resolver-the-caller-supplies-and-a-status-list-counts-only-when-its-token-verifies-and-its-sub-equals-the-uri.md):
  A token's status is read through a resolver the caller supplies, and a status list counts only when its token
  verifies and its sub equals the URI — amended here
- [ADR-1663](1663-a-status-list-outage-is-answered-with-503-by-the-bearer-and-dpop-schemes.md): A status list
  outage is answered with 503 by the bearer and DPoP schemes
- [ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md):
  NCode.Jose.Discovery ships an HTTP status list token resolver that follows a bounded number of redirects and
  caches each token within its ttl and exp
- draft-ietf-oauth-status-list-21 and draft-ietf-oauth-sd-jwt-vc-28
- [#581](https://github.com/NCodeGroup/Jose/issues/581) (this decision)
