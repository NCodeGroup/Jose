# 1566. NCode.Jose.Json holds the JSON value model and its strict readers, and NCode.Jose.Time the whole-second time helpers

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

`NCode.Jose.Json` and `NCode.Jose.Time` are two of the product's foundation packages, which any package of the product
may reference
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
decision 3), named with the prefix the whole product shares
([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
decision 4). The JSON value model and its strict readers
([ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md))
serve the JWK, JOSE, EdDSA, key-model, JWT, SD-JWT and CWT packages. The whole-second helpers serve the JWT, SD-JWT and
CWT packages, which write a time that must equal the `NumericDate` it round-trips through.

This record holds decisions 1 and 3 of
[NCodeGroup/identity ADR-1543](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1543-the-json-value-model-and-the-whole-second-time-helpers-go-with-ncode-jose-and-the-payload-serializer-and-periods-stay.md),
read at `v0.7.4` on 2026-12-05.

## Decision

**`NCode.Jose.Json` holds the JSON value model and its strict readers, and `NCode.Jose.Time` holds the whole-second time
helpers.**

1. **`NCode.Jose.Json`**, namespace `NCode.Jose.Json`, holds `JsonElements`, `DateCoercion`, `ObjectGraphExtensions`,
   `WholeInt32JsonConverter`, `ObjectJsonConverter`, `ObjectJsonConverterOptions`, `ObjectJsonDateStringHandling`,
   `ObjectJsonIntegerHandling` and `ObjectJsonRealHandling`. The only package it references that reaches a consumer is
   `NCode.Buffers`.
2. **`NCode.Jose.Time`**, namespace `NCode.Jose.Time`, holds `DateTimeExtensions`, `DateTimeOffsetExtensions` and
   `TimeProviderExtensions`: `WithPrecisionInSeconds()` on `DateTime` and `DateTimeOffset`, and
   `GetUtcNowWithPrecisionInSeconds()` and `GetTimestampWithPrecisionInSeconds()` on `TimeProvider`, so a time the
   product writes equals the `NumericDate` it round-trips through. It references no package that reaches a consumer.
   `NCode.Jwt`, `NCode.Jwt.SdJwt` and `NCode.Cwt` reference it.

## Options considered

- **The whole-second helpers in `NCode.Jose.Json`.** Rejected: they are time values, not JSON, and a CWT writes them as
  CBOR.
- **A copy of the helpers in each package that uses them.** Rejected: two copies of one rule drift, and the packages'
  times would stop matching.
- **One foundation package for JSON and one for time (chosen).**

## Consequences

- A package of the product that reads JSON claims or writes a whole-second time references the foundation package that
  holds it, and none copies either.
- Smell: a copy of a type this record lists in another package, or a reference from either package to a package that
  reaches a consumer beyond those this record names.

## References

- [NCodeGroup/identity ADR-1543](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1543-the-json-value-model-and-the-whole-second-time-helpers-go-with-ncode-jose-and-the-payload-serializer-and-periods-stay.md)
  — decisions 1 and 3, split from it
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product's package names
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — foundation packages
- [ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md):
  A NumericDate and a whole number a remote party sends are read strictly through the readers of NCode.Jose.Json
  — the strict readers
- `src/NCode.Jose.Json/NCode.Jose.Json.csproj`, `src/NCode.Jose.Json/JsonElements.cs`
- `src/NCode.Jose.Time/NCode.Jose.Time.csproj`, `src/NCode.Jose.Time/TimeProviderExtensions.cs`
- [#17](https://github.com/NCodeGroup/Jose/issues/17) (this decision)
