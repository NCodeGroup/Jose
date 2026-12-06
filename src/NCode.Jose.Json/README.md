# NCode.Jose.Json

The JSON value model that JOSE, JWT, COSE and CWT share and OAuth and OpenID Connect build on: `NumericDate` coercion
(`DateCoercion`), claim sets as object graphs (`ObjectGraphExtensions`, `ObjectJsonConverter`), strict claim reads on
`JsonElement` (`JsonElements`) and the strict whole-number converter (`WholeInt32JsonConverter`).

A value a remote party sends, such as a `NumericDate` or a whole number, is read strictly through one set of readers
([ADR-1563](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md)).

## Registration

The package registers nothing: its types are static readers, converters and extension methods.

## Related Packages

- A foundation of the NCode.Jose product that any of its packages and any NCode.Identity package may reference; it
  references `NCode.Buffers` and nothing else
  ([ADR-1566](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1566-ncode-jose-json-holds-the-json-value-model-and-its-strict-readers-and-ncode-jose-time-the-whole-second-time-helpers.md)).
- `NCode.Jwk`, `NCode.Jose` and `NCode.Jwt` build their key, token and claim models on it.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1567](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  text only through strict encodings, such as the strict base64url that `JsonElements` decodes a claim's bytes from.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
