<!-- template:package-header -->
# NCode.Jose.Discovery

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Discovery%2FNCode.Jose.Discovery.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Discovery#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Remote JSON Web Key Sets for NCode.Jose: a source fetches a `jwks_uri` over HTTPS, caches its public keys,
refreshes when a token names a key it lacks, and gives the JWT validator its keys. A fetch refuses `http`, every
redirect, a link-local address, a loopback or private address unless the source allows the private network, an
oversized body and a body that is not a JWK Set.

## Registration

`AddDiscoveryLibrary()` registers the discovery clients; `AddJsonWebKeySetSource` registers a named source.

<!-- snippet: DiscoveryRegistration -->
```cs
services
    .AddSecretsLibrary()
    .AddJoseLibrary()
    .AddDiscoveryLibrary()
    .AddJsonWebKeySetSource("issuer", options =>
        options.Address = "https://issuer.example/.well-known/jwks.json"
    );
```
<!-- endSnippet -->

## Validating a JWT

`UseJsonWebKeySetSource` resolves the JWT validator's keys from a source.

<!-- snippet: DiscoveryValidation -->
```cs
var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
    .UseJsonWebKeySetSource(source)
    .ValidateIssuer("https://issuer.example");
```
<!-- endSnippet -->

## Related Packages

- `NCode.Jose.Discovery.Abstractions` holds the contracts this package implements.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1615](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)
  and
  [ADR-1616](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  the transport policy and the cache.
- NCode.Jose is pre-release: its API changes without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
