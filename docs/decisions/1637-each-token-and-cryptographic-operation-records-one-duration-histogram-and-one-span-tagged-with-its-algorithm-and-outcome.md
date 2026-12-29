# 1637. Each token and cryptographic operation records one duration histogram and one span, tagged with its algorithm and outcome

- **Status:** Accepted (amended by 1655, 1670, 1676, 1680, 1697, 1733, 1739)
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

[project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md)
decision 1 gives each signal one owner, ASP.NET Core's `http.server.request.duration` and System.Net.Http's
`http.client.request.duration` owning requests and outbound calls.
[ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) decisions 2 and 3 have a project trace
only its own mechanisms, each span mirroring a duration histogram with the same attributes.

Microsoft Learn's ASP.NET Core built-in authentication and authorization metrics (read 2026-12-13) has the meter
`Microsoft.AspNetCore.Authentication` record `aspnetcore.authentication.authenticate.duration` from ASP.NET Core 10.0, a
histogram in `s` with `aspnetcore.authentication.scheme`, `aspnetcore.authentication.result` (`success`, `failure`,
`none`) and `error.type`.

OpenTelemetry's semantic conventions, Recording errors (read 2026-12-13), have an operation that throws or returns an
error code failed. Its duration histogram carries `error.type`, which a successful operation leaves out; one metric
holding successes and failures is recommended over one per status; the span and the metric of one operation carry the
same `error.type`, and the span's status is `Error`.

Microsoft Learn's Creating Metrics (read 2026-12-13) has a histogram suit timing, and its bucket boundaries are advice
to the collecting tool, given through `InstrumentAdvice<T>`. NCode.Secrets advises 0.005 to 10 s for an outbound call,
as OpenTelemetry does for HTTP
([NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)).

The public operations are: `IJoseSerializer` (`VerifyJws`, `DecodeAsync`, `DeserializeAsync`, and `CreateEncoder` for
signing or encryption); `IJwtEncoder.EncodeAsync` and `IJwtValidator.ValidateAsync`; `ISdJwtIssuer.IssueAsync`,
`ISdJwtHolder.CreatePresentationAsync` and `ISdJwtVerifier.VerifyAsync`; `ICoseSerializer` (`EncodeSign1Async`,
`EncodeSignAsync`, `EncodeMac0`, `EncodeMac`, `EncodeEncrypt0`, `EncodeEncrypt`, `Verify` and `Decrypt`);
`ICwtIssuer.IssueAsync` and `ICwtValidator.ValidateAsync`; and `IJsonWebKeySetSource.GetKeysAsync` and
`IProviderMetadataSource.GetMetadataAsync`, which answer from a cache, run one fetch per source and serve the last good
document after a failed refresh
([ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md),
[ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md)).
The DPoP proof service signs and verifies through `IJoseSerializer`.

## Decision

**Each public signing, verification, encryption, decryption, issuance, presentation and validation operation records one
duration histogram and one span, tagged with its algorithm and its outcome; a discovery fetch does the same, and a key
set or metadata lookup is counted by its cache result.**

1. **The histograms.** One row per histogram:

   | Meter | Histogram | Recorded around | Attributes |
   | --- | --- | --- | --- |
   | `NCode.Jose` | `ncode.jose.sign.duration` | the signing of a JWS by an encoder for `JoseSigningOptions` | `ncode.jose.algorithm` |
   | `NCode.Jose` | `ncode.jose.verify.duration` | `VerifyJws` and a `DecodeAsync` or `DeserializeAsync` of a JWS | `ncode.jose.algorithm` |
   | `NCode.Jose` | `ncode.jose.encrypt.duration` | the encryption of a JWE by an encoder for `JoseEncryptionOptions` | `ncode.jose.algorithm`, `ncode.jose.encryption_algorithm` |
   | `NCode.Jose` | `ncode.jose.decrypt.duration` | a `DecodeAsync` or `DeserializeAsync` of a JWE | `ncode.jose.algorithm`, `ncode.jose.encryption_algorithm` |
   | `NCode.Jwt` | `ncode.jwt.encode.duration` | `IJwtEncoder.EncodeAsync` | `ncode.jose.algorithm` |
   | `NCode.Jwt` | `ncode.jwt.validate.duration` | `IJwtValidator.ValidateAsync` | `ncode.jose.algorithm` |
   | `NCode.Jwt.SdJwt` | `ncode.jwt.sd_jwt.issue.duration` | `ISdJwtIssuer.IssueAsync` | `ncode.jose.algorithm` |
   | `NCode.Jwt.SdJwt` | `ncode.jwt.sd_jwt.present.duration` | `ISdJwtHolder.CreatePresentationAsync` | `ncode.jose.algorithm` |
   | `NCode.Jwt.SdJwt` | `ncode.jwt.sd_jwt.verify.duration` | `ISdJwtVerifier.VerifyAsync` | `ncode.jose.algorithm` |
   | `NCode.Cose` | `ncode.cose.sign.duration` | `EncodeSign1Async` and `EncodeSignAsync` | `ncode.cose.algorithm`, `ncode.cose.message_type` |
   | `NCode.Cose` | `ncode.cose.mac.duration` | `EncodeMac0` and `EncodeMac` | `ncode.cose.algorithm`, `ncode.cose.message_type` |
   | `NCode.Cose` | `ncode.cose.encrypt.duration` | `EncodeEncrypt0` and `EncodeEncrypt` | `ncode.cose.algorithm`, `ncode.cose.message_type` |
   | `NCode.Cose` | `ncode.cose.verify.duration` | `Verify` | `ncode.cose.algorithm`, `ncode.cose.message_type` |
   | `NCode.Cose` | `ncode.cose.decrypt.duration` | `Decrypt` | `ncode.cose.algorithm`, `ncode.cose.message_type` |
   | `NCode.Cwt` | `ncode.cwt.issue.duration` | `ICwtIssuer.IssueAsync` | `ncode.cose.algorithm` |
   | `NCode.Cwt` | `ncode.cwt.validate.duration` | `ICwtValidator.ValidateAsync` | `ncode.cose.algorithm` |
   | `NCode.Jose.Discovery` | `ncode.jose.discovery.fetch.duration` | one fetch of a key set or metadata document, its retries included | `ncode.jose.discovery.document` |

   Every row also carries `ncode.jose.outcome` and, for an outcome other than `success`, `error.type`.
2. **No counter beside a histogram.** The histogram's count is the operation's count. The one counter is
   `ncode.jose.discovery.lookups` (`{lookup}`), for an answer with no duration of its own: each answer of `GetKeysAsync`
   or `GetMetadataAsync`, tagged with `ncode.jose.discovery.document` and `ncode.jose.discovery.cache_result`.
3. **Bucket advice.** An operation's histogram advises 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025,
   0.05, 0.1, 0.25, 0.5, 1, 2.5, 5 and 10 s, an estimate that spans an in-process signature and one through a remote
   key; a fetch's histogram advises 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5 and 10 s, as
   NCode.Secrets' remote calls do.
4. **The outcome.** `ncode.jose.outcome` is `success`; `canceled` when an `OperationCanceledException` ends the
   operation after the caller's token is canceled, or when a `JwtValidationResult` carries one as its `Exception` after
   the caller's token is canceled, since the JWT validator reports every exception its work throws in its result; or
   `failure` for any other exception and for a result that reports a failure (a `JwtValidationResult`,
   `SdJwtVerificationResult` or `CwtValidationResult` whose `IsValid` is false). Every outcome other than `success` sets
   `error.type`, as
   [ADR-1638](1638-no-token-claim-key-identifier-key-material-header-value-or-exception-message-reaches-telemetry-and-a-failure-is-recorded-as-its-code.md)
   decision 3 says, and the span's status to `Error`.
5. **The algorithm.** `ncode.jose.algorithm` is the `alg` of the outermost JOSE header and
   `ncode.jose.encryption_algorithm` its `enc`, each only when it is the code of an algorithm the algorithm collection
   registers, and `_OTHER` otherwise, also when the header can't be read; `ncode.cose.algorithm` is the `Name` of the
   `CoseAlgorithm` the catalog holds for the message's algorithm, else `_OTHER`; `ncode.cose.message_type` is `sign1`,
   `sign`, `mac0`, `mac`, `encrypt0` or `encrypt`.
6. **The spans.** Each operation of decision 1 is one span, of kind `Internal`, started where the operation starts,
   under the caller's current activity, with the histogram's attributes; a JWT validation's span holds its JOSE
   verification's span, and a fetch's span holds the span System.Net.Http starts for the HTTP call.
7. **Lookups.** `ncode.jose.discovery.document` is `key_set` or `provider_metadata`;
   `ncode.jose.discovery.cache_result` is `hit` (a cached document within its lifetime answered, a lookup within the
   refresh cooldown included), `miss` (no document was cached and a fetch answered), `refresh` (an expired document or
   an unknown `kid` led to a fetch that answered), `stale` (a refresh failed and the last good document answered,
   [ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md))
   or `failure` (no document could answer, and the lookup threw).
8. **Owned elsewhere.** NCode.Secrets records each remote key call
   ([NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)),
   System.Net.Http each HTTP request of a fetch (`http.client.request.duration`), and ASP.NET Core the bearer scheme's
   authentication (`aspnetcore.authentication.authenticate.duration`) and the JWK Set endpoint's requests
   (`http.server.request.duration`), so `NCode.Jwt.AspNetCore` records no instrument or span of its own. Parsing,
   inspection, JWK projection and DPoP proofs record nothing apart from the JOSE operations they make. An operation this
   record doesn't list records nothing until a record adds it.
9. **The stories.** #135 records the `NCode.Jose` rows, #136 those of `NCode.Jwt`, `NCode.Jwt.SdJwt`, `NCode.Cose` and
   `NCode.Cwt`, and #137 those of `NCode.Jose.Discovery`, each with its rows in [metrics.md](../metrics.md).

## Options considered

- **(a) A counter beside each histogram, as NCode.Secrets ADR-1599 has.** Rejected: the histogram's count is that count,
  OpenTelemetry recommends one metric for successes and failures, and two instruments of one fact can drift
  (project-template ADR-0113 decision 1).
- **(b) One histogram per package with the operation as an attribute.** Rejected: a span named after it couldn't tell a
  signing from a verification, and the operations carry different attributes.
- **(c) `error.type` alone, success read from its absence.** Rejected: #134 asks for an outcome, ASP.NET Core's
  authentication histogram carries a result beside `error.type`, and a caller's cancellation stays apart from a failure.
- **(d) Instruments in `NCode.Jwt.AspNetCore` for the scheme and the endpoint.** Rejected: ASP.NET Core 10.0 measures
  both, and the validator's span sits under the request's.
- **(e) A histogram and a span per public operation, and a counter only for lookups.** Chosen.

## Consequences

- The error rate, latency and algorithm mix of each operation come from one histogram; a key source that answers from a
  stale copy shows in `stale` lookups before it fails.
- Smell: a counter of what a histogram counts, an instrument in `NCode.Jwt.AspNetCore`, or a span around an HTTP call or
  a remote key call.

## References

- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an
  unknown kid
  — the cache and the refresh cooldown
- [ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md):
  A failed discovery fetch throws a DiscoveryException with a machine-readable code, and a stale answer is logged
  — a stale answer after a failed refresh
- [ADR-1636](1636-each-package-names-its-meter-and-activity-source-after-itself-and-its-instruments-attributes-and-spans-in-opentelemetrys-dotted-style.md):
  Each package names its meter and activity source after itself, and its instruments, attributes and spans in
  OpenTelemetry's dotted style
  — the names
- [ADR-1638](1638-no-token-claim-key-identifier-key-material-header-value-or-exception-message-reaches-telemetry-and-a-failure-is-recorded-as-its-code.md):
  No token, claim, key identifier, key material, header value or exception message reaches telemetry, and a failure is
  recorded as its code
  — what is never recorded
- [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) — one
  owner per signal
- [project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) — one activity source
  named like its meter
- [NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)
  — the remote key signals and their bucket advice, at `v1.1.0` (read 2026-12-13)
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs` (`NCodeGroup/Jose` branch `main`, read 2026-12-13): the JWT
  validator returns the exception its work throws, cancellation included, in its result
- Microsoft Learn, read 2026-12-13: ASP.NET Core built-in authentication and authorization metrics; Creating Metrics
- OpenTelemetry semantic conventions, Recording errors (read 2026-12-13)
- [#134](https://github.com/NCodeGroup/Jose/issues/134) (this decision)
