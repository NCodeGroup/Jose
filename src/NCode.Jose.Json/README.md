<!-- template:package-header -->
# NCode.Jose.Json

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Json%2FNCode.Jose.Json.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Json#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The JSON value model that JOSE, JWT, COSE and CWT share and OAuth and OpenID Connect build on: `NumericDate` coercion
(`DateCoercion`), claim sets as object graphs (`ObjectGraphExtensions`, `ObjectJsonConverter`), strict claim reads on
`JsonElement` (`JsonElements`) and the strict whole-number converter (`WholeInt32JsonConverter`).

A value a remote party sends, such as a `NumericDate` or a whole number, is read strictly through one set of readers
([ADR-1563](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md)).

The package is trim and native AOT compatible. `ObjectJsonConverter` reads a JSON object or array, and writes a value
by its runtime type, through the type information that the resolver of the options in play supplies, never by
reflection of its own: in a trimmed or native AOT application, that resolver supplies `Dictionary<string, object>`,
`List<object>` and each type a graph holds
([ADR-1641](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1641-every-shipping-package-is-trim-and-aot-compatible-unless-its-readme-says-otherwise-and-json-type-information-comes-from-the-options-resolver.md)).

## Registration

The package registers nothing: its types are static readers, converters and extension methods.

## Related Packages

- A foundation of the NCode.Jose product that any of its packages may reference; it
  references `NCode.Buffers` and nothing else
  ([ADR-1566](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md)).
- `NCode.Jwk`, `NCode.Jose` and `NCode.Jwt` build their key, token and claim models on it.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1567](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  text only through strict encodings, such as the strict base64url that `JsonElements` decodes a claim's bytes from.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
