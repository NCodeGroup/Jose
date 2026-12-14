# 1660. A blank Authorization value is a malformed header, answered with invalid_request

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1622

## Context

[ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
decision 5 reads the token of exactly one `Authorization` value whose auth-scheme is `Bearer`, answers no header or
another scheme with no result, and names two cases malformed: two or more `Authorization` values, and `Bearer` without
a `b64token`.
[ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)
decision 3 answers a malformed header, as ADR-1622 decision 5 defines it, with 400 and `error="invalid_request"`, and
[ADR-1640](1640-the-dpop-scheme-validates-the-token-then-its-proof-and-answers-each-failure-code-as-rfc-9449-names-it.md)
decision 3 names a blank value malformed for the `DPoP` scheme.

A blank value, one `Authorization` value that is empty or holds only spaces, fits neither of ADR-1622's cases: it is
no other scheme, since it names none. RFC 9110 §11.6.2 defines `Authorization = credentials`, and §11.4
`credentials = auth-scheme [ 1*SP ( token68 / #auth-param ) ]`, so a value without an auth-scheme doesn't match the
grammar. Microsoft's handler answers such a value with no result, as it answers an empty token
(`src/Security/Authentication/JwtBearer/src/JwtBearerHandler.cs`, `dotnet/aspnetcore` branch `release/10.0`, read
2026-12-14). `BearerTokenReader`, which both schemes share, reads a blank value as malformed.

## Decision

**One `Authorization` value that is empty or holds only spaces is a malformed header, which the `Bearer` scheme answers
with 400 and `error="invalid_request"`, as it answers the other malformed headers.**

1. **Malformed.** A header is malformed when it has two or more `Authorization` values, one blank value, or `Bearer`
   without a `b64token`.
2. **Whatever the scheme.** A blank value names no scheme, so each scheme of `NCode.Jwt.AspNetCore` reads it as
   malformed, the `DPoP` scheme's included (ADR-1640 decision 3), and none leaves it to another scheme to answer.
3. **The answer.** ADR-1624 decision 3 answers it, as it answers every malformed header that ADR-1622 decision 5
   names; ADR-1624 defines a malformed header by that decision alone, so its text needs no change.
4. **Amends.** This record amends ADR-1622 decision 5, which names two malformed cases.

## Options considered

- **(a) No result, as Microsoft's handler answers.** Rejected: the value matches no grammar of RFC 9110 §11.4, and no
  result hides a client's error behind another scheme's challenge, as ADR-1622 option (d) rejects for `Bearer` without
  a token.
- **(b) A malformed header.** Chosen.

## Consequences

- A client that sends an empty `Authorization` header learns from the 400 that its request is malformed.
- Smell: a blank `Authorization` value answered as a missing header.

## References

- ADR-1622 (amended), ADR-1624 and ADR-1640, linked above
- `src/NCode.Jwt.AspNetCore/Authentication/BearerTokenReader.cs`
- `src/Security/Authentication/JwtBearer/src/JwtBearerHandler.cs` (`dotnet/aspnetcore` branch `release/10.0`, read
  2026-12-14)
- RFC 9110 §11.4 and §11.6.2 (credentials and the `Authorization` header)
- [#165](https://github.com/NCodeGroup/Jose/issues/165) (this decision)
