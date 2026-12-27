# 1615. A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core

- **Status:** Accepted (amended by 1676 and 1728)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

Whoever can change a fetched key set forges every token the host accepts (RFC 7517 §9.1), and a document with another
server's keys impersonates it (RFC 8414 §6.2, OpenID Connect Discovery 1.0 §7.2). RFC 8414 §3 and §2 require `https`
for the metadata path and `jwks_uri`; OpenID Connect Discovery 1.0 §3 for the issuer, the endpoints and `jwks_uri`, and
§7.1 a TLS server certificate check.

Project-template
[ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md) caps a body while
it streams, refuses every redirect and vets the address in `SocketsHttpHandler.ConnectCallback`, resolving the host once
so DNS rebinding can't pass; its floor has no setting for a URL a user, tenant or client supplies.
[ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 1 forbids `Microsoft.Extensions.Http.Resilience` and asks a record to name the pipeline of the first outbound
call. The addresses this package fetches are ones the host configures and the `jwks_uri` their documents name, and a
provider in the host's own network, or on loopback in development, is common.

Cloud metadata services answer at `169.254.169.254`, link-local, on AWS, Azure and Google Cloud, and AWS's IPv6
endpoint `fd00:ec2::254` is inside `fc00::/7` (AWS EC2 user guide, read 2026-12-12). With a proxy,
`SocketsHttpHandler` calls `ConnectCallback` with the proxy's host and port, not the target's (dotnet/runtime
`release/10.0`, `HttpConnectionPool.cs`, read 2026-12-12).

Identity bounds its guarded client with Polly.Core: a total timeout, then a jittered exponential retry, then an attempt
timeout; `AttemptTimeout` 10 s, `TotalTimeout` 30 s, `MaxRetryAttempts` 2, `RetryDelay` 1 s; it retries only after a
408, a 429, a 5xx or a timeout, ignores `Retry-After`, and never retries a connection or name-resolution error
([identity ADR-1315](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1315-calls-to-caller-supplied-urls-share-one-guarded-bounded-client-and-one-single-flight-helper.md)
and
[identity ADR-1385](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1385-no-shipping-package-replaces-its-consumers-logging-generator-or-carries-microsoft-extensions-http-resilience.md)).
Polly.Core 8.9.1 has no package dependency for a target of .NET 8 or later (nuget.org, read 2026-12-12).

Measured on 2026-12-12: of six providers' documents the largest was Microsoft Entra ID's `common` key set, 14 496
bytes; the Entra ID, Google and GitHub Actions metadata documents were 1 217 to 1 728 bytes; each answered
`application/json`, some with `charset=utf-8`; none redirected. An ML-DSA-87 public key is 2 592 bytes (FIPS 204).

## Decision

**Every fetch is a GET of an absolute `https` address that refuses every redirect, connects only to an address its
connect callback vetted, and is bounded by a Polly.Core pipeline and a byte cap, each limit an option validated when
the host starts.**

1. **HTTPS only.** A configured address and every address a document names is an absolute `https` URL without user
   information or fragment; any other is refused with `address_refused`, a configured one when the host starts. No
   setting allows `http`; a development provider serves HTTPS with a development certificate. Certificate validation is
   the platform's, and no handler sets `ServerCertificateCustomValidationCallback`.
2. **No redirect.** `AllowAutoRedirect` is `false`, and a 3xx answer other than a 304 fails with `redirect_refused`.
3. **The address floor.** The primary handler is a `SocketsHttpHandler` whose `ConnectCallback` resolves the host once,
   skips each refused address, connects to an address it vetted and fails with `address_refused` when none is left. An
   IPv4-mapped (`::ffff:0:0/96`) or NAT64 (`64:ff9b::/96`) address is judged by the IPv4 address it carries.
   - Always refused:
     - `0.0.0.0/8` and `::`
     - link-local `169.254.0.0/16` and `fe80::/10`
     - `100.64.0.0/10`
     - multicast `224.0.0.0/4` and `ff00::/8`
     - `240.0.0.0/4` and broadcast
     - `192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`
     - `fec0::/10`
     - `fd00:ec2::254`
   - Refused unless the source allows the private network:
     - `127.0.0.0/8` and `::1`
     - `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`
     - `fc00::/7`
4. **The private network per source.** A source's options carry `AllowPrivateNetwork`, `false` by default; a source
   that sets it fetches through `NCode.Jose.Discovery.PrivateNetwork`, every other through `NCode.Jose.Discovery`, so
   the two never share a pooled connection, and an issuer's `jwks_uri` follows its issuer. Only options of addresses the
   host's configuration names carry it: an address a caller passes at run time, such as a client's registered
   `jwks_uri`, goes through `NCode.Jose.Discovery`, whose floor nothing changes, as project-template ADR-0145 decision 3
   asks.
5. **No proxy, no cookies.** `UseProxy` and `UseCookies` are `false`, since with a proxy the callback would vet the
   proxy. A host that needs an egress proxy replaces the primary handler
   ([ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md)
   decision 5) and enforces the floor at its proxy.
6. **The pipeline.** The named clients' `HttpClient.Timeout` is `Timeout.InfiniteTimeSpan`, and a `DelegatingHandler`
   runs a Polly.Core pipeline, the total timeout, then a jittered exponential retry, then the attempt timeout, reading
   time from the registered `TimeProvider`, as identity ADR-1385 builds it. Only GET is sent; a retry follows a 408, a
   429, a 5xx or an attempt timeout, ignores `Retry-After`, and never follows a connection, name-resolution, TLS or
   floor failure. This is the pipeline ADR-1559 decision 1 asks a record to name.
7. **The cap while streaming.** A fetch sends with `HttpCompletionOption.ResponseHeadersRead`; a `Content-Length` above
   `MaxResponseSizeBytes` is refused before the body is read, and reading stops once the bytes pass the cap,
   `response_too_large`. `AutomaticDecompression` is `All`, and the cap counts decoded bytes.
8. **Content types.** A key set's `Content-Type` is `application/jwk-set+json` (RFC 7517 §8.5) or `application/json`, a
   metadata document's `application/json` (RFC 8414 §3.2, OpenID Connect Discovery 1.0 §4.2), compared without regard
   to case; a `charset` other than `utf-8` (RFC 8259 §8.1), or a missing or other type, fails with
   `content_type_refused`. `Accept` names the same types.
9. **Options.** `DiscoveryOptions` holds `AttemptTimeout` (10 s), `TotalTimeout` (30 s), `MaxRetryAttempts` (2),
   `RetryDelay` (1 s) and `MaxResponseSizeBytes` (1 048 576, the limit of
   [ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md));
   its validator refuses, when the host starts, a timeout that isn't positive, an attempt timeout above the total,
   retries outside 0 to 10, a negative delay and a cap below 1 (project-template
   [ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)).

## Options considered

- **(a) `Microsoft.Extensions.Http.Resilience`.** Rejected: ADR-1559 decision 1 forbids it.
- **(b) A retry loop of the package's own.** Rejected: a second implementation, with its own tests, of what the NCode
  family runs on Polly.Core.
- **(c) Redirects followed within the same host.** Rejected: no measured provider redirects, a redirect lets a path the
  host didn't configure answer, and project-template ADR-0145 refuses every redirect.
- **(d) `http` behind a development setting.** Rejected: RFC 8414 and OpenID Connect Discovery 1.0 require `https`, and
  a development setting reaches production.
- **(e) No private address at all, as identity's floor.** Rejected: a provider in the host's own network or on loopback
  could never be reached; the private network is admitted per configured source, and link-local and cloud metadata
  addresses stay refused.
- **(f) A smaller cap, such as identity's 100 KB for a client's set.** Rejected: a provider's set with certificate
  chains or ML-DSA keys runs far past a client's, and one fetch in flight per source
  ([ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md))
  bounds the memory.
- **(g) HTTPS, no redirect, a vetted connection, a Polly.Core pipeline and a streaming cap.** Chosen.

## Consequences

- A slow or hostile endpoint costs a fetch at most `TotalTimeout` and `MaxResponseSizeBytes`.
- A provider that redirects or serves `http` is configured at its final `https` address.
- Only a source that sets `AllowPrivateNetwork` reaches an internal provider, and none reaches a link-local address.
- Tests replace the primary handler and test the floor on its own.
- Smell: a named client with `AllowAutoRedirect` or `UseProxy` `true`, a callback that resolves a host twice, a setting
  that admits a link-local address, or a body read without the cap.

## References

- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — outbound HTTP calls and the first pipeline's record
- [ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md):
  A JWE payload decompresses only up to a configured limit, and a failed decompression is an error of its own
  — the 1 048 576-byte limit
- [ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md):
  Remote key sets and provider metadata are the package pair NCode.Jose.Discovery, which fetches through
  IHttpClientFactory
  — the package pair and its named clients
- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an
  unknown kid
  — one fetch in flight per source
- [project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)
  — options validated at startup
- [project-template ADR-0145](project-template/0145-outbound-calls-are-bounded-and-caller-supplied-urls-are-guarded.md)
  — bounded outbound calls and guarded URLs
- [identity ADR-1315](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1315-calls-to-caller-supplied-urls-share-one-guarded-bounded-client-and-one-single-flight-helper.md)
  — identity's guarded client
- [identity ADR-1385](https://github.com/NCodeGroup/identity/blob/v0.13.1/docs/decisions/1385-no-shipping-package-replaces-its-consumers-logging-generator-or-carries-microsoft-extensions-http-resilience.md)
  — identity's Polly.Core pipeline
- dotnet/runtime `release/10.0` `HttpConnectionPool.cs`, the AWS EC2 user guide and the nuget.org package page of
  `Polly.Core`
- RFC 7517 §8.5 and §9.1, RFC 8259 §8.1, RFC 8414 §2, §3, §3.2 and §6.2, OpenID Connect Discovery 1.0 §3, §4.2, §7.1
  and §7.2, FIPS 204
- [#122](https://github.com/NCodeGroup/Jose/issues/122) (this decision)
