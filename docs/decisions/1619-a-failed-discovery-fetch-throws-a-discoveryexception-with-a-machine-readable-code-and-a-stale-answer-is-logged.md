# 1619. A failed discovery fetch throws a DiscoveryException with a machine-readable code, and a stale answer is logged

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

[project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) sets a failure's code where
it is detected, as a snake_case `public const string` of one static class, an open vocabulary. An exception carries
`FailureCode` as an `init` property with a documented default, a layer above passes a lower layer's code through
unchanged, and a message never holds a secret.

[ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) applies
it to JWT validation: `JwtValidationFailureCodes` is open, `JwtValidationException.FailureCode` defaults to
`invalid_token`, `JwtValidationResult.FailureCode` returns the exception's code and `invalid_token` for any other
exception, and `DefaultJwtValidator.ValidateAsync` turns every exception into a failed result.
[project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md)
decision 2 answers a correctness guard whose store fails with 503 and a stable code, never 401, 403 or 404.

[identity ADR-1315](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1315-calls-to-caller-supplied-urls-share-one-guarded-bounded-client-and-one-single-flight-helper.md)
and
[identity ADR-1106](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1106-a-clients-jwks-uri-key-set-is-fetched-when-needed-shared-between-callers-and-never-served-stale.md)
log a failed fetch with a reason from one vocabulary, naming the URL without user information, query or fragment, never
an address.
[ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 5 and
[project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) put
metrics on `System.Diagnostics.Metrics`, and #137 measures the fetches.

## Decision

**Every failure of a fetch, its answer or its document is one exception type, `DiscoveryException`, whose `FailureCode`
comes from `DiscoveryFailureCodes` and is set where the failure is detected; the JWT binding passes the code through on
a `JwtValidationException`, and a stale answer is a success with a logged warning.**

1. **The exception.** `DiscoveryException` derives from `Exception`, lives in `NCode.Jose.Discovery.Abstractions`, and
   has `FailureCode` as an `init` property defaulting to `fetch_failed`; its inner exception is the cause, such as an
   `HttpRequestException`, a `TimeoutException` or a `JsonException`. Its message names the address without user
   information, query or fragment and says what failed, never a resolved IP address, the body or a key member's value.
2. **The codes.** `DiscoveryFailureCodes` is a `public static class` of `public const string` names in
   `NCode.Jose.Discovery.Abstractions`:

   | Constant | Value | Reported when |
   | --- | --- | --- |
   | `FetchFailed` | `fetch_failed` | no answer within the timeouts and retries (a connection, name-resolution or TLS failure, or a timeout), or a final status that is neither 200, nor a 3xx answer other than a 304, nor a 304 to a fetch that sent `If-None-Match`; the default |
   | `AddressRefused` | `address_refused` | an address that isn't absolute `https` or has user information or a fragment, or a host that resolves only to refused addresses |
   | `RedirectRefused` | `redirect_refused` | a 3xx answer other than a 304 |
   | `ResponseTooLarge` | `response_too_large` | a body past the cap |
   | `ContentTypeRefused` | `content_type_refused` | a type or `charset` not accepted |
   | `DocumentInvalid` | `document_invalid` | a body that isn't a JSON object, a duplicate member, a set whose `keys` is missing or isn't an array, a mistyped metadata member, a metadata document without `issuer`, or no `jwks_uri` where keys are needed |
   | `PrivateKeyRefused` | `private_key_refused` | a set carrying a private member |
   | `IssuerMismatch` | `issuer_mismatch` | a document whose `issuer` isn't the one requested |

3. **A remembered failure.** A caller within
   [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)'s
   cooldown gets a `DiscoveryException` with the remembered failure's code and message.
4. **Cancellation.** A caller's own cancellation is an `OperationCanceledException`, never a `DiscoveryException`; a
   timeout of the shared fetch is `fetch_failed` with a `TimeoutException` inside.
5. **The JWT binding passes the code through.** The resolver
   [ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md)
   decision 4 binds catches a `DiscoveryException` and throws a `JwtValidationException` whose `FailureCode` is the
   discovery code unchanged and whose inner exception is the `DiscoveryException`; `JwtValidationFailureCodes` doesn't
   list these codes (ADR-1564 decision 1). A token without `iss`, or whose `iss` no configured issuer matches, is
   `invalid_issuer`
   ([ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md)),
   and a `kid` still missing after a refresh is the validator's own `key_not_found`.
6. **An outage is not a bad token.** Every `DiscoveryFailureCodes` value says the host couldn't get the provider's keys
   or metadata, which a caller answers as project-template ADR-0144 decision 2 answers a failed correctness store, with
   503, never 401; the ASP.NET Core records (#125) say how that host answers.
7. **A stale answer is logged.** It returns its keys or document as a fresh one does. Through `[LoggerMessage]` methods
   the package logs a failed refresh served stale at warning level, once per failed fetch, with its code, the address as
   decision 1 writes it and when the window ends, and a failure thrown to callers at error level; a skipped key at debug
   level
   ([ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md)).
   Metrics are #137's.

## Options considered

- **(a) An exception type per failure.** Rejected: a caller catches one type and branches on its code (project-template
  ADR-0111).
- **(b) A `JwtValidationException` thrown by the source.** Rejected: the source also serves metadata and CWT callers,
  and its abstractions would reference JWT for its exception.
- **(c) Map the codes onto `JwtValidationFailureCodes`.** Rejected: a mapping table loses the codes it doesn't list
  (project-template ADR-0111 decision 4).
- **(d) An empty set for a failure.** Rejected: a failed read never reads as absent (project-template ADR-0144), and an
  empty set reads as a bad token.
- **(e) A stale answer reported through the result or an exception.** Rejected: the token validates against keys that
  were valid; a warning, and #137's metric, carry it.
- **(f) One exception type with an open code, passed through, and a logged stale answer.** Chosen.

## Consequences

- A caller branches on `FailureCode`, logs the message, and answers an outage with 503.
- Another failure kind adds a constant.
- Smell: code that matches a discovery message's text, a failure answered with an empty set, a message holding an IP
  address or a key member, or a discovery code mapped onto another.

## References

- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — logging and metrics
- [ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md) — the
  JWT validation failure codes
- [ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md):
  Remote key sets and provider metadata are the package pair NCode.Jose.Discovery, which fetches through
  IHttpClientFactory
  — the package pair and the JWT binding
- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an
  unknown kid
  — the cache and its cooldown
- [ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md):
  A fetched JWK Set yields only public keys through the projection catalog, and a set with a private member is refused
  — what a fetched key is
- [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one requested
  — metadata discovery and `invalid_issuer`
- [project-template ADR-0111](project-template/0111-failures-carry-a-machine-readable-code.md) — failures carry a
  machine-readable code
- [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) —
  metrics
- [project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md) —
  correctness guards fail closed
- [identity ADR-1106](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1106-a-clients-jwks-uri-key-set-is-fetched-when-needed-shared-between-callers-and-never-served-stale.md)
  — a client's key set
- [identity ADR-1315](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1315-calls-to-caller-supplied-urls-share-one-guarded-bounded-client-and-one-single-flight-helper.md)
  — calls to caller-supplied URLs
- [#122](https://github.com/NCodeGroup/Jose/issues/122) (this decision)
