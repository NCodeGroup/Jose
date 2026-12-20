# 1638. No token, claim, key identifier, key material, header value or exception message reaches telemetry, and a failure is recorded as its code

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

[project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md)
decision 4 takes every attribute value from a vocabulary the code controls and records a request value that names no
known member as `_OTHER`. [ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) decision 4 keeps
every token, key, cookie, session handle, password, user or customer identifier and request path off a span.
[ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md) keeps secrets out
of logs. [ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) and
[ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) give a
failure a machine-readable snake_case code set where it is detected.
[ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) keeps a vocabulary open, so a custom handler passes a
code of its own.

The failure codes are `JwtValidationResult.FailureCode` (`JwtValidationFailureCodes`), `SdJwtException.FailureCode` and
`SdJwtVerificationResult.FailureCode` (`SdJwtVerificationFailureCodes`), `CoseException.FailureCode`
(`CoseFailureCodes`), `CwtValidationResult.FailureCode` (`CwtValidationFailureCodes`) and
`DiscoveryException.FailureCode` (`DiscoveryFailureCodes`). `JoseException` and the exceptions derived from it in
`NCode.Jose.Exceptions`, such as `JoseInvalidSignatureException`, `JoseIntegrityException` and
`JoseDecompressionException`, carry no code.

OpenTelemetry's semantic conventions, Recording errors (read 2026-12-13), set `error.type` on a failed operation's span
and duration histogram, an exception's type name being its value for an exception, and set the span's status
description to the exception's message; an exception that reaches the caller is recorded or logged once. ASP.NET Core's
authentication metrics set `error.type` to the exception type's full name (Microsoft Learn, read 2026-12-13).
[NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)
decision 4 puts no key material, key identifier or exception message on a tag, and records no exception event.

Whoever sends a token chooses its header and payload; a `kid`, an issuer or an address makes one series per value; an
exception's message is free text that no check bounds.

## Decision

**No token or part of one, claim, key identifier, thumbprint, key material, header value, address or exception message
is ever an attribute, a span name, an event or a status description; every value is a constant of the product or
`_OTHER`, and a failure is recorded as its code.**

1. **Never recorded.** None of these is an attribute value, a span name, an event or a status description:
   - a token or any part of it: its compact or JSON serialization, a header, the payload, a signature, a ciphertext, a
     disclosure or a COSE message;
   - a claim's name or value, `iss`, `sub`, `aud`, `jti` and `nonce` included;
   - a key identifier (`kid`), a thumbprint (`jkt`, `x5t#S256`) or a certificate;
   - key material, a secret or a content encryption key;
   - a header value other than `alg` and `enc` as
     [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
     decision 5 bounds them;
   - an issuer, a `jwks_uri` or any other address, or a source's name;
   - an exception's message or stack trace.
2. **Bounded values.** Every attribute value is a constant of the product's code, the code of a registered algorithm, a
   failure's code or an exception's full type name as decision 3 says, or `_OTHER`, never a string built from input; the
   only numbers are durations and counts.
3. **A failure is its code.** `error.type` is the failure's code where it carries one: `JwtValidationResult.FailureCode`
   (ADR-1564), `SdJwtException.FailureCode` or `SdJwtVerificationResult.FailureCode`, `CoseException.FailureCode`,
   `CwtValidationResult.FailureCode`, or `DiscoveryException.FailureCode`
   ([ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md)).
   A JOSE failure, which carries none, records the exception's full type name, such as
   `NCode.Jose.Exceptions.JoseInvalidSignatureException`, and so does any other exception. A `canceled` outcome records
   its exception's full type name, such as `System.OperationCanceledException`, rather than a code, also when a
   `JwtValidationResult` carries that exception and reports `invalid_token` as its `FailureCode`. A code is the constant
   set where the failure is detected, never text from the token; a host's own code passes as it is.
4. **No exception data on a span.** A failed operation's span has the status `Error` with no description, no
   `Activity.AddException` call and no event; the exception reaches the caller, which logs it.
5. **No baggage.** The packages read and write no `Activity` baggage and add no link.
6. **Tests.** Each story's tests run a failing operation with a token, a claim and a `kid` of known text, and assert
   that no attribute value, span name or status description of any measurement or span holds that text or the
   exception's message.

## Options considered

- **(a) The span's status description set to the exception's message, as OpenTelemetry's guidance says.** Rejected: free
  text that no check bounds, which a later change can make quote a header, a claim or a key's name.
- **(b) The `kid` as an attribute, to watch a key rotation.** Rejected: one series per key, and project-template
  ADR-0114 decision 4 keeps keys off spans; the host's own log can carry it.
- **(c) The issuer or the `jwks_uri` as an attribute of a fetch.** Rejected: a remote address, which project-template
  ADR-0113 decision 4 refuses; ADR-1619's log of a stale answer names the address.
- **(d) The token's `alg` as written.** Rejected: the sender picks it, so it would name series at will.
- **(e) Bounded constants, codes for failures and nothing of the token.** Chosen.

## Consequences

- A metric or a trace sent to a third-party backend holds nothing that authenticates or identifies anyone; an operator
  finds which token failed in the host's logs, through the trace.
- Smell: an attribute whose value is read from a token, a key or an exception, a status description, an `AddException`
  call, or a failing-operation test that doesn't look for the token's text.

## References

- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) — a vocabulary stays open, so a host's code passes
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) — the
  JWT validation failure code
- [ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md):
  A failed discovery fetch throws a DiscoveryException with a machine-readable code, and a stale answer is logged
  — the discovery failure code and the log of a stale answer
- [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md):
  Each token and cryptographic operation records one duration histogram and one span, tagged with its algorithm and
  outcome
  — the operations, their outcome and their algorithm attributes
- [project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) — a failure carries a
  machine-readable code
- [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) —
  bounded attribute values
- [project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) — what stays off a span
- [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  — secrets stay out of logs
- [NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)
  — no key material, identifier or message on a tag
- OpenTelemetry semantic conventions, Recording errors (read 2026-12-13)
- Microsoft Learn, ASP.NET Core built-in authentication and authorization metrics (read 2026-12-13)
- [#134](https://github.com/NCodeGroup/Jose/issues/134) (this decision)
