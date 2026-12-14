# NCode.Jose Metrics and Traces

This catalog is the contract for every metric and span NCode.Jose defines. Dashboards and alerts are built
against it, so a change that adds, renames or removes a meter, an instrument, an attribute, an attribute value, an
activity source or a span updates this file in the same pull request. The reasons behind the rules are in
[ADR-0113](decisions/project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) and
[ADR-0114](decisions/project-template/0114-one-activity-source-named-like-its-meter.md).

## What Belongs Here

- Every meter and instrument the project's code creates, with its unit and attributes.
- Every attribute the project adds to a built-in instrument, such as the request instrument
  `http.server.request.duration` through `IHttpMetricsTagsFeature`.
- Every activity source and span the project's code starts.

Built-in instruments and spans of .NET and ASP.NET Core are not listed unless the project enriches them.

## Naming Rules

- A meter and an activity source are named after the project that owns them, as public constants sharing one root
  (`Product.Area`), so a host subscribes to all of them with one wildcard (`Product.*`).
- An instrument is named `{product}.{area}.{name}` in lowercase dotted form; an attribute that the OpenTelemetry
  semantic conventions define keeps its standard name (`error.type`, `http.route`).
- Units are UCUM: a duration is a histogram in seconds (`s`), and a count uses an annotation (`{request}`, `{item}`).
- A span is named after the duration histogram it mirrors, without the `.duration` suffix, and carries the same
  attributes.
- Every attribute value comes from a vocabulary the project defines; a value from a request that is not a known member
  is recorded as `_OTHER`. No attribute carries an identifier of a user, customer or resource, a remote address, or a
  secret.

## Meters and Instruments

One row per instrument; an empty table means NCode.Jose defines none.

| Name | Type | Unit | Attributes and their values | Owner |
| --- | --- | --- | --- | --- |
| `ncode.jose.sign.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | `ncode.jose.algorithm`: the registered `alg` code, or `_OTHER`; `ncode.jose.outcome`: `success`, `failure` or `canceled`; `error.type`: the exception's full type name, unless the outcome is `success` | `NCode.Jose` |
| `ncode.jose.verify.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.jose.sign.duration` | `NCode.Jose` |
| `ncode.jose.encrypt.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.jose.sign.duration`, and `ncode.jose.encryption_algorithm`: the registered `enc` code, or `_OTHER` | `NCode.Jose` |
| `ncode.jose.decrypt.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.jose.encrypt.duration` | `NCode.Jose` |
| `ncode.jwt.encode.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | `ncode.jose.algorithm`: the registered `alg` code of the token's outermost header, or `_OTHER`; `ncode.jose.outcome`: `success`, `failure` or `canceled`; `error.type`: the exception's full type name, unless the outcome is `success` | `NCode.Jwt` |
| `ncode.jwt.validate.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.jwt.encode.duration`, except that `error.type` of a `failure` the result reports is its `JwtValidationResult.FailureCode`; a result that carries an `OperationCanceledException` after the caller's token is canceled is `canceled` | `NCode.Jwt` |
| `ncode.jwt.sd_jwt.issue.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | `ncode.jose.algorithm`: the registered `alg` code of the issuer-signed JWT, or `_OTHER`; `ncode.jose.outcome`: `success`, `failure` or `canceled`; `error.type`: an `SdJwtException`'s `FailureCode`, else the exception's full type name, unless the outcome is `success` | `NCode.Jwt.SdJwt` |
| `ncode.jwt.sd_jwt.present.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.jwt.sd_jwt.issue.duration` | `NCode.Jwt.SdJwt` |
| `ncode.jwt.sd_jwt.verify.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.jwt.sd_jwt.issue.duration`, and `error.type` of a rejected presentation is its `SdJwtVerificationResult.FailureCode` | `NCode.Jwt.SdJwt` |
| `ncode.cose.sign.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | `ncode.cose.algorithm`: the `Name` of the registered COSE algorithm of the message's body, or of its first signature in a `COSE_Sign` message, such as `ES256` or `HMAC 256/256`, or `_OTHER`; `ncode.cose.message_type`: `sign1`, `sign`, `mac0`, `mac`, `encrypt0` or `encrypt`, or `_OTHER` for a message that can't be read; `ncode.jose.outcome`: `success`, `failure` or `canceled`; `error.type`: a `CoseException`'s `FailureCode`, else the exception's full type name, unless the outcome is `success` | `NCode.Cose` |
| `ncode.cose.mac.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cose.sign.duration` | `NCode.Cose` |
| `ncode.cose.encrypt.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cose.sign.duration` | `NCode.Cose` |
| `ncode.cose.verify.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cose.sign.duration` | `NCode.Cose` |
| `ncode.cose.decrypt.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cose.sign.duration` | `NCode.Cose` |
| `ncode.cose.countersign.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cose.sign.duration`, with the countersigner's algorithm and the countersigned message's type | `NCode.Cose` |
| `ncode.cose.verify_countersignatures.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cose.verify.duration`; a countersignature that fails is in the result, and the outcome is `success` | `NCode.Cose` |
| `ncode.cwt.issue.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | `ncode.cose.algorithm`: the `Name` of the registered COSE algorithm of the token's outermost layer, so an encrypted token's content encryption algorithm, or `_OTHER`; `ncode.jose.outcome`: `success`, `failure` or `canceled`; `error.type`: a `CoseException`'s `FailureCode`, else the exception's full type name, unless the outcome is `success` | `NCode.Cwt` |
| `ncode.cwt.validate.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cwt.issue.duration`, and `error.type` of a rejected token is its `CwtValidationResult.FailureCode` | `NCode.Cwt` |
| `ncode.cwt.countersign.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cwt.issue.duration`, with the countersigner's algorithm | `NCode.Cwt` |
| `ncode.cwt.encrypt.duration` | Histogram (`double`), buckets 0.0001 to 10 | `s` | As `ncode.cwt.issue.duration`, with the content encryption algorithm | `NCode.Cwt` |
| `ncode.jose.discovery.fetch.duration` | Histogram (`double`), buckets 0.005 to 10 | `s` | `ncode.jose.discovery.document`: `key_set`, `provider_metadata` or `status_list`; `ncode.jose.outcome`: `success` or `failure`, since a fetch runs under no caller's token; `error.type`: the `DiscoveryException.FailureCode`, such as `fetch_failed`, else the exception's full type name, unless the outcome is `success` | `NCode.Jose.Discovery` |
| `ncode.jose.discovery.lookups` | Counter (`long`) | `{lookup}` | `ncode.jose.discovery.document`: `key_set`, `provider_metadata` or `status_list`; `ncode.jose.discovery.cache_result`: `hit`, `miss`, `refresh`, `stale` or `failure`; a lookup that its caller's token cancels is not counted | `NCode.Jose.Discovery` |

## Activity Sources and Spans

One row per span; an empty table means NCode.Jose starts none.

| Activity source | Span | Mirrors histogram | Attributes and their values | Owner |
| --- | --- | --- | --- | --- |
| `NCode.Jose` | `ncode.jose.sign` | `ncode.jose.sign.duration` | The histogram's; kind `Internal`; status `Error`, with no description, unless the outcome is `success` | `NCode.Jose` |
| `NCode.Jose` | `ncode.jose.verify` | `ncode.jose.verify.duration` | As `ncode.jose.sign` | `NCode.Jose` |
| `NCode.Jose` | `ncode.jose.encrypt` | `ncode.jose.encrypt.duration` | As `ncode.jose.sign` | `NCode.Jose` |
| `NCode.Jose` | `ncode.jose.decrypt` | `ncode.jose.decrypt.duration` | As `ncode.jose.sign` | `NCode.Jose` |
| `NCode.Jwt` | `ncode.jwt.encode` | `ncode.jwt.encode.duration` | As `ncode.jose.sign`; holds the JOSE signing and encryption spans of the token | `NCode.Jwt` |
| `NCode.Jwt` | `ncode.jwt.validate` | `ncode.jwt.validate.duration` | As `ncode.jose.sign`; holds the JOSE verification and decryption spans of the token and, when its status is checked, the span of its status list token | `NCode.Jwt` |
| `NCode.Jwt.SdJwt` | `ncode.jwt.sd_jwt.issue` | `ncode.jwt.sd_jwt.issue.duration` | As `ncode.jose.sign`; holds the JOSE signing span of the issuer-signed JWT | `NCode.Jwt.SdJwt` |
| `NCode.Jwt.SdJwt` | `ncode.jwt.sd_jwt.present` | `ncode.jwt.sd_jwt.present.duration` | As `ncode.jose.sign`; holds the JOSE signing span of the Key Binding JWT | `NCode.Jwt.SdJwt` |
| `NCode.Jwt.SdJwt` | `ncode.jwt.sd_jwt.verify` | `ncode.jwt.sd_jwt.verify.duration` | As `ncode.jose.sign`; holds the `ncode.jwt.validate` spans of the issuer-signed JWT and the Key Binding JWT | `NCode.Jwt.SdJwt` |
| `NCode.Cose` | `ncode.cose.sign` | `ncode.cose.sign.duration` | As `ncode.jose.sign` | `NCode.Cose` |
| `NCode.Cose` | `ncode.cose.mac` | `ncode.cose.mac.duration` | As `ncode.jose.sign` | `NCode.Cose` |
| `NCode.Cose` | `ncode.cose.encrypt` | `ncode.cose.encrypt.duration` | As `ncode.jose.sign` | `NCode.Cose` |
| `NCode.Cose` | `ncode.cose.verify` | `ncode.cose.verify.duration` | As `ncode.jose.sign` | `NCode.Cose` |
| `NCode.Cose` | `ncode.cose.decrypt` | `ncode.cose.decrypt.duration` | As `ncode.jose.sign` | `NCode.Cose` |
| `NCode.Cose` | `ncode.cose.countersign` | `ncode.cose.countersign.duration` | As `ncode.jose.sign` | `NCode.Cose` |
| `NCode.Cose` | `ncode.cose.verify_countersignatures` | `ncode.cose.verify_countersignatures.duration` | As `ncode.jose.sign` | `NCode.Cose` |
| `NCode.Cwt` | `ncode.cwt.issue` | `ncode.cwt.issue.duration` | As `ncode.jose.sign`; holds the token's COSE spans | `NCode.Cwt` |
| `NCode.Cwt` | `ncode.cwt.validate` | `ncode.cwt.validate.duration` | As `ncode.jose.sign`; holds the token's COSE spans | `NCode.Cwt` |
| `NCode.Cwt` | `ncode.cwt.countersign` | `ncode.cwt.countersign.duration` | As `ncode.jose.sign`; holds the token's COSE countersigning span | `NCode.Cwt` |
| `NCode.Cwt` | `ncode.cwt.encrypt` | `ncode.cwt.encrypt.duration` | As `ncode.jose.sign`; holds the token's COSE encryption span | `NCode.Cwt` |
| `NCode.Jose.Discovery` | `ncode.jose.discovery.fetch` | `ncode.jose.discovery.fetch.duration` | As `ncode.jose.sign`; current while the document is requested, so it holds the `System.Net.Http` span of each request of the fetch, its retries included | `NCode.Jose.Discovery` |
