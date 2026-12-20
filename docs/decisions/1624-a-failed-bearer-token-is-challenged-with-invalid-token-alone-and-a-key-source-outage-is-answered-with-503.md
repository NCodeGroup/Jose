# 1624. A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503

- **Status:** Accepted (amended by 1630, 1661, 1663)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 6750 §3: a request without credentials, or whose token doesn't grant access, gets `WWW-Authenticate` with the
auth-scheme `Bearer`; a request whose token failed SHOULD get `error`, and MAY get `error_description` and `error_uri`.
§3.1: `invalid_request` with 400, `invalid_token` with 401, `insufficient_scope` with 403; a request with no
authentication information SHOULD get no error code.

Microsoft's `JwtBearerOptions.IncludeErrorDetails` is `true`, which writes `error_description` from the type of each
exception in the failure, such as an expired token or an unknown signature key
(`src/Security/Authentication/JwtBearer/src/JwtBearerHandler.cs` and `JwtBearerOptions.cs`, `dotnet/aspnetcore` branch
`release/10.0`, read 2026-12-12).
[ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)
decision 6: a failure's reason is for people, and code acts on `FailureCode`. `JwtValidationResult.FailureCode` is
`invalid_token` for an exception that isn't a `JwtValidationException`.

[ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md)
decision 5 passes a discovery failure to the JWT validator as a `JwtValidationException` whose `FailureCode` is the
`DiscoveryFailureCodes` value and whose inner exception is the `DiscoveryException`; decision 6 answers it with 503,
never 401, as
[project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md)
decision 2 answers a failed correctness store, with a problem details body and a stable code, which
[project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) puts in an extension
member `code`. RFC 9457 §3 defines problem details, `application/problem+json`, with `title`, `status` and extension
members (§3.2); RFC 9110 §15.6.4 defines 503.

## Decision

**A missing token is challenged with `Bearer` alone, a failed token with `error="invalid_token"` alone and a malformed
header with `error="invalid_request"`; a failure that an outage of the key source causes is answered with 503 and its
code; and no answer carries an exception message, a reason or the token.**

Decisions 1 to 4 are the answers by case:

| Case | Status | Answer |
| --- | --- | --- |
| 1. No credentials | 401 | `WWW-Authenticate: Bearer` |
| 2. A failed token | 401 | `WWW-Authenticate: Bearer error="invalid_token"` |
| 3. A malformed header | 400 | `WWW-Authenticate: Bearer error="invalid_request"` |
| 4. An outage | 503 | no `WWW-Authenticate`; an `application/problem+json` body |

Decision 2 answers a failed token whatever its `FailureCode`, one of ADR-1564's codes or a custom handler's. Decision 3
answers a malformed header
([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
decision 5). Decision 4 answers a failure whose exception, or an inner exception of it, is a `DiscoveryException`; its
body has a `title` of `Service Unavailable`, a `status` of 503 and a `code`, the failure's `FailureCode` passed through.
#128, which binds an authority, adds this answer and the reference to `NCode.Jose.Discovery.Abstractions`; while no key
source fails that way, decision 2 answers every failure.

5. **Nothing else.** No answer carries `error_description`, `error_uri`, an exception message, a failure reason, a key
   identifier or the token, and a 400 or 401 carries no `FailureCode`: its `error`, when it has one, is `invalid_token`
   or `invalid_request` (RFC 6750 §3.1), and the `code` of project-template ADR-0111 rides in a problem details body,
   which only the 503 has. The package adds no `realm` or `scope`; a host adds them in `OnChallenge`.
6. **Forbidden.** 403 with no `WWW-Authenticate`, since the handler can't tell which scope a policy wanted; a host's
   `OnForbidden` can add `error="insufficient_scope"` and `scope`.
7. **The events first.** `OnChallenge` sees the error it would send, `invalid_token`, `invalid_request` or none, the
   failure and the status, and may change them or write the answer itself; `OnForbidden` may write the 403 itself. Both
   are events of
   [ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md)
   decision 4.
8. **Logged, not sent.** Each failure is logged through `[LoggerMessage]` at information level with the scheme, its
   `FailureCode` and its exception, never the token (ADR-1564 decision 6,
   [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)).

## Options considered

- **(a) `error_description` from the failure, as Microsoft's default.** Rejected: it tells a caller which check its
  token failed, such as an expiry or a key the server lacks.
- **(b) The `FailureCode` as the `error`, such as `expired`.** Rejected: RFC 6750 §3.1 defines three codes, and a client
  acts the same on each failure.
- **(c) 401 for an outage, as #128's acceptance says.** Rejected: ADR-1619 decision 6 and project-template ADR-0144
  decision 2: an outage signs nobody out.
- **(d) A malformed header answered as a missing token.** Rejected: RFC 6750 §3.1's `invalid_request` names it.
- **(e) `invalid_token` alone, `invalid_request` for a malformed header, and 503 for an outage.** Chosen.

## Consequences

- A client learns only that its token failed, and an operator reads the code in the log; a client of an unreachable
  provider gets 503 and retries.
- Smell: an `error_description` the package writes, a `FailureCode` in a 401, or an outage answered with 401.

## References

- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) — a JWT
  validation failure carries a machine-readable code
- [ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md):
  A failed discovery fetch throws a DiscoveryException with a machine-readable code, and a stale answer is logged
  — a failed discovery fetch throws a `DiscoveryException`
- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the
  Authorization header
  — the scheme and where its token is read
- [ADR-1623](1623-a-validated-tokens-principal-is-the-jwt-validators-claims-identity-and-the-token-is-kept-only-when-the-host-asks.md):
  A validated token's principal is the JWT validator's claims identity, and the token is kept only when the host asks
  — the result and the events
- [project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) — failures carry a
  machine-readable code
- [project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md) —
  correctness guards fail closed
- [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  — secrets are never logged
- `src/Security/Authentication/JwtBearer/src/JwtBearerHandler.cs` and `JwtBearerOptions.cs` (`dotnet/aspnetcore`
  branch `release/10.0`, read 2026-12-12)
- RFC 6750 §3 and §3.1 (the `WWW-Authenticate` challenge and its error codes)
- RFC 9457 §3 and §3.2 (problem details and extension members)
- RFC 9110 §15.6.4 (503 Service Unavailable)
- [#125](https://github.com/NCodeGroup/Jose/issues/125) (this decision)
