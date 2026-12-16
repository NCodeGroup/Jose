<!-- template:package-header -->
# NCode.Jose.Discovery.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Discovery.Abstractions%2FNCode.Jose.Discovery.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Discovery.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of remote JSON Web Key Sets and provider metadata for NCode.Jose: `IJsonWebKeySetSource` and its
options, `IProviderMetadataSource` and its options, the typed `ProviderMetadata` with its `ProviderMetadataKinds`,
`DiscoveryOptions`, the `StatusListTokenResolverOptions` of the status list token resolver, `DiscoveryException` with
its `DiscoveryFailureCodes`, and the `DiscoveryLibrary` marker.

## Registration

The package registers nothing: `AddDiscoveryLibrary()` from `NCode.Jose.Discovery` registers the implementations.

## Experimental APIs

SD-JWT VC and the Token Status List follow Internet-Drafts, so their APIs here carry `ExperimentalAttribute`:
`ProviderMetadataKinds.JwtVcIssuer` and `ProviderMetadata.Jwks`, which read JWT VC Issuer Metadata, carry
`[Experimental("NCJEXP0001")]`, and `StatusListTokenResolverOptions` carries `[Experimental("NCJEXP0002")]`.

The compiler reports an error where code uses an experimental API until that code's project suppresses its ID, such as
with `<NoWarn>$(NoWarn);NCJEXP0001;NCJEXP0002</NoWarn>` in the project file, and a minor release may change or
remove it
([ADR-1689](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)).

## Related Packages

- `NCode.Jose.Discovery` is the implementation.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1614](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md):
  remote key sets are the package pair NCode.Jose.Discovery.
- [ADR-1618](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  provider metadata is used only when its issuer is the one configured.
- NCode.Jose is pre-release: its API changes without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
