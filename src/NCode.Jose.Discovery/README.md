<!-- template:package-header -->
# NCode.Jose.Discovery

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Discovery%2FNCode.Jose.Discovery.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Discovery#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Remote JSON Web Key Sets, provider metadata and Token Status Lists for NCode.Jose: a source fetches a `jwks_uri` over
HTTPS, caches its public keys, refreshes when a token names a key it lacks, and gives the JWT validator its keys; a
provider metadata source reads an issuer's OAuth 2.0, OpenID Connect or JWT VC Issuer metadata and resolves a token's
keys from the `jwks_uri`, or the `jwks` JWT VC Issuer Metadata holds, of the issuer it names; and the status list token
resolver fetches the status list token a JWT or CWT names in its `status` claim and keeps it for its `ttl`, never past
its `exp`. A fetch refuses `http`, a link-local address, a loopback or private address unless a key set or metadata
source allows the private network, an oversized body and a body that is not the document it asks for; a key set or
metadata fetch follows no redirect, and a status list fetch follows a few, each to an address it vets again.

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

## Checking a token's status

`AddStatusListTokenResolver()` registers an `IStatusListTokenResolver` that fetches each status list token
`ValidateTokenStatus` or `CwtTokenStatusCheck` asks for through the `NCode.Jose.Discovery.StatusList` client,
follows at most `MaxRedirects` redirects, 3 by default, and keeps each token for its `ttl`, else until its `exp`,
between 1 minute and 1 hour and never past its `exp`. Once a token is no longer fresh, a failed refresh fails the
check with `status_list_unavailable`, unless `StaleLifetime` lets the last good token answer.

<!-- snippet: DiscoveryStatusListRegistration -->
```cs
jose.AddDiscoveryLibrary()
    .AddJsonWebKeySetSource("issuer", options =>
        options.Address = "https://issuer.example/.well-known/jwks.json"
    )
    .AddStatusListTokenResolver(options => options.MaxRedirects = 1);
```
<!-- endSnippet -->

Each check still verifies the list token it gets, under the parameters you pass for list tokens.

<!-- snippet: DiscoveryStatusListValidation -->
```cs
var source = provider.GetRequiredKeyedService<IJsonWebKeySetSource>("issuer");
var resolver = provider.GetRequiredService<IStatusListTokenResolver>();
var listParameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
    .UseJsonWebKeySetSource(source)
    .ValidateStatusListToken("https://issuer.example");
var parameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["ES256"] }
    .UseJsonWebKeySetSource(source)
    .ValidateIssuer("https://issuer.example")
    .ValidateTokenStatus(resolver, listParameters);
```
<!-- endSnippet -->

## Experimental APIs

The Token Status List follows an Internet-Draft, so `StatusListTokenResolverRegistration`, whose
`AddStatusListTokenResolver()` registers the resolver, and `DiscoveryHttpClientNames.StatusList` carry
`[Experimental("NCJEXP0002")]`, as do the types of `NCode.Jose.StatusLists` that the status samples above use. The
kind `ProviderMetadataKinds.JwtVcIssuer` of `NCode.Jose.Discovery.Abstractions` is an SD-JWT VC API and carries
`[Experimental("NCJEXP0001")]`.

The compiler reports an error where code uses an experimental API until that code's project suppresses its ID, such as
with `<NoWarn>$(NoWarn);NCJEXP0001;NCJEXP0002</NoWarn>` in the project file, and a minor release may change or
remove it
([ADR-1689](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)).

## Related Packages

- `NCode.Jose.Discovery.Abstractions` holds the contracts this package implements.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1615](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  and
  [ADR-1616](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  the transport policy and the cache.
- [ADR-1618](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  provider metadata, used only when its issuer is the one configured, and keys by issuer.
- [ADR-1652](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md):
  JWT VC Issuer Metadata, whose keys are its `jwks` or its `jwks_uri`.
- [ADR-1676](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md):
  the status list token resolver, its redirects and its cache.
- [Support and compatibility policy](https://jose.ncode.io/reference/support-policy/): what a version number promises,
  which .NET releases the packages target, which versions get security fixes and how a public API is deprecated and
  removed.
