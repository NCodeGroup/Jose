<!-- template:package-header -->
# NCode.Jose.Discovery

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Discovery%2FNCode.Jose.Discovery.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Discovery#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Remote JSON Web Key Sets and provider metadata for NCode.Jose: a source fetches a `jwks_uri` over HTTPS, caches its
public keys, refreshes when a token names a key it lacks, and gives the JWT validator its keys; a provider metadata
source reads an issuer's OAuth 2.0, OpenID Connect or JWT VC Issuer metadata and resolves a token's keys from the
`jwks_uri`, or the `jwks` JWT VC Issuer Metadata holds, of the issuer it names. A fetch refuses `http`, every redirect,
a link-local address, a loopback or private address unless the source allows the private network, an oversized body
and a body that is not the document it asks for.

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

## Discovering a provider

`AddProviderMetadataSource` registers a named source for an issuer, whose metadata is used only when its `issuer` is
that issuer, character for character.

<!-- snippet: DiscoveryProvider -->
```cs
jose.AddDiscoveryLibrary()
    .AddProviderMetadataSource("issuer", options =>
        options.Issuer = "https://issuer.example"
    );
```
<!-- endSnippet -->

`UseProviderMetadataSources` resolves a token's keys from the `jwks_uri`, or the `jwks` a source of the kind
`ProviderMetadataKinds.JwtVcIssuer` reads, of the configured issuer its `iss` names, and fails any other token with
`invalid_issuer` before a request.

<!-- snippet: DiscoveryProviderValidation -->
```cs
var source = provider.GetRequiredKeyedService<IProviderMetadataSource>("issuer");
var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
    .UseProviderMetadataSources(source)
    .ValidateIssuer(source.Issuer);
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
- [ADR-1618](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  provider metadata, used only when its issuer is the one configured, and keys by issuer.
- [ADR-1652](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md):
  JWT VC Issuer Metadata, whose keys are its `jwks` or its `jwks_uri`.
- NCode.Jose is pre-release: its API changes without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
