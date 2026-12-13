<!-- template:package-header -->
# NCode.Jose.DPoP.Http

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.DPoP.Http%2FNCode.Jose.DPoP.Http.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.DPoP.Http#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Opt-in DPoP (RFC 9449) for `HttpClient` in NCode.Jose: a delegating handler puts a fresh proof, signed by the JOSE
library's proof service, in the `DPoP` header of each request a client sends, with the request's access token hash when
its `Authorization` scheme is `DPoP`. It keeps the last `DPoP-Nonce` each origin returns, per client, and sends a
request once more with the new nonce when the server answers `use_dpop_nonce`, only when the request's body can be sent
again. It never sends a proof anywhere but the request's own `DPoP` header, and never logs a proof or a token.

## Registration

`AddDPoPProofs` extends the `IHttpClientBuilder` that `AddHttpClient` returns and takes the
`IServiceBuilder<JoseLibrary>` that `AddJoseLibrary()` returns, so the handler can't be added without the proof service.
Its function returns the asymmetric key and signature algorithm that sign the proofs, and runs once for each handler
the client factory builds.

## Related Packages

- `NCode.Jose` registers the proof service the handler calls.
- `NCode.Jose.Abstractions` holds the proof service's contract and the signing credentials.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1633](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1633-dpop-proofs-are-added-to-httpclient-requests-by-a-handler-of-the-opt-in-package-ncode-jose-dpop-http-which-retries-once-for-a-nonce.md):
  DPoP proofs are added to `HttpClient` requests by a handler of this package, which retries once for a nonce.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
