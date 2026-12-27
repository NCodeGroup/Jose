# 1726. Two fuzz targets read provider metadata documents and the Authorization header's bearer tokens

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** NCode Group
- **Amends:** 1725

## Context

[ADR-1692](1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)
fuzzes the parsers of untrusted input through one target per parser group, and
[ADR-1725](1725-three-fuzz-targets-read-asymmetric-jose-messages-compressed-jwe-payloads-and-dpop-responses.md)
adds three targets and the assemblies they read. Two parsers that read untrusted input are reached by no target.

- `NCode.Jose.Discovery` reads a provider metadata document that a provider serves through `ProviderMetadataReader`,
  which types its members, checks its `issuer` and, for JWT VC Issuer Metadata, imports the keys of its `jwks`.
- `NCode.Jwt.AspNetCore` reads the `Authorization` header of every request through `BearerTokenReader`, for the
  `Bearer` and `DPoP` schemes.

Both readers are internal, and the harness references neither package. ADR-1692's consequences ask a new parser of
untrusted input for a target, its seeds and its row in the workflow's matrix.

## Decision

**The harness gains the `provider-metadata` and `bearer-token` targets, reaches both readers through
`InternalsVisibleTo`, and `build/Invoke-Fuzz.ps1` instruments the two packages that hold them.**

1. **`provider-metadata`.** Reads its input's first byte as the kind, JWT VC Issuer Metadata when it is odd and
   OpenID Connect otherwise, and the rest as the document, which it checks and parses as the discovery fetcher
   does a body: valid UTF-8, no escape of a lone surrogate, and JSON without a duplicate member. It then reads the
   document with `ProviderMetadataReader.Read` for a fixed issuer. Its seeds are an OpenID Connect document, a JWT
   VC Issuer Metadata document whose `jwks` holds the harness's P-256 public key, and a document of another issuer.
2. **`bearer-token`.** Decodes its input as UTF-8 and reads each of its lines as one value of the `Authorization`
   header, through `BearerTokenReader.Read` for the `Bearer` scheme and for the `DPoP` scheme. Its seeds are a
   `Bearer` token, a `DPoP` token, two `Authorization` values and a `Basic` value.
3. **The harness.** `tests/NCode.Jose.Fuzz` references `NCode.Jose.Discovery` and `NCode.Jwt.AspNetCore`, and each
   of those packages names `NCode.Jose.Fuzz` in an `InternalsVisibleTo` beside its test project's.
4. **The instrumented assemblies.** `build/Invoke-Fuzz.ps1` instruments `NCode.Jose.Discovery.dll` and
   `NCode.Jwt.AspNetCore.dll` beside the assemblies of ADR-1725 decision 5, and the matrix of
   `.github/workflows/fuzz.yml` runs each new target.
5. **A finding.** ADR-1692 decision 3 holds: `provider-metadata` ignores a `DiscoveryException`, which documents a
   refused document, and `bearer-token` ignores nothing, since its reads return a status. A finding takes the path
   of ADR-1692 decision 6.

This record extends the targets and the instrumented assemblies of ADR-1725. ADR-1692's decisions hold as they are.

## Options considered

- **The public entry points: a provider metadata source behind a stub handler, and an authentication handler in an
  ASP.NET Core test server.** Rejected: each input would also run the cache, the transport or the request pipeline,
  slower and further from the parser the target is for.
- **`InternalsVisibleTo` for the harness (chosen).** The readers are called as their packages call them, with no
  public member added for a test.

## Consequences

- The daily fuzz run takes two more jobs.
- libFuzzer's coverage feedback reaches the discovery and ASP.NET Core packages.
- Smell: a target that reads an assembly the script doesn't instrument, or a reader the harness calls with input the
  package's own caller never passes.

## References

- [tests/NCode.Jose.Fuzz](../../tests/NCode.Jose.Fuzz/README.md), [build/Invoke-Fuzz.ps1](../../build/Invoke-Fuzz.ps1)
  and [fuzz.yml](../../.github/workflows/fuzz.yml)
- [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one
  requested — the reader the `provider-metadata` target reads through
- RFC 6750 §2.1 and RFC 9449 §7.1: the `Bearer` and `DPoP` `Authorization` schemes
- [#566](https://github.com/NCodeGroup/Jose/issues/566) (this decision)
