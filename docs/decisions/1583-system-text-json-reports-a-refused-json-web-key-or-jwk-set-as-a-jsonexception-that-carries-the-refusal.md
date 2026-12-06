# 1583. System.Text.Json reports a refused JSON Web Key or JWK Set as a JsonException that carries the refusal

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** NCode Group
- **Amends:** 1573

## Context

`JsonWebKey` and `JsonWebKeySet` in `src/NCode.Jwk` bind the internal converters `JsonWebKeyJsonConverter` and
`JsonWebKeySetJsonConverter` by attribute
([ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)
decision 12). Each converter's `Read` builds the key or the set as the constructors and `Parse` do, and the build
refuses members the model can't hold with an `ArgumentException`: a key that is not a JSON object or lacks a non-empty
string `kty`, a set without its `keys` array, and a key or a set that carries a private member
([ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)
decisions 1 and 3). A converter passes no parameter name, so the refusal's `ParamName` is `null`.

`JsonSerializer.Deserialize` reports a document it can't read as a `JsonException`, the exception a `JsonConverter<T>`
throws for a value it can't convert. A caller that reads a fetched JWK Set, or a document that holds a key as one of
its values, catches `JsonException` for a document it can't read, and an `ArgumentException` escapes that handler as a
fault in the caller's own arguments. When a converter throws a `JsonException` with a message, `System.Text.Json`
keeps the message and sets the exception's `Path`, `LineNumber` and `BytePositionInLine` to where the value sits, such
as `$` for the root and `$.holder` for a dictionary's value (.NET 10, checked 2026-12-06). No product path reads a key
or a set through the converters: each builds a key with a constructor.

## Decision

**`System.Text.Json` reports a key or a set the model refuses as a `JsonException` whose message is the refusal's and
whose inner exception is the refusal's `ArgumentException`. The constructors and `Parse` throw `ArgumentException`.**

1. **The converters wrap every refusal.** `JsonWebKeyJsonConverter.Read` and `JsonWebKeySetJsonConverter.Read` catch
   the `ArgumentException` the build throws and throw a `JsonException` with its message and the refusal as its inner
   exception. The message names a private member, never its value (ADR-1573 decision 1), and the refusal's
   `ParamName` is `null`.
2. **The serializer locates the value.** The converters set no `Path`: `System.Text.Json` sets `Path`, `LineNumber`
   and `BytePositionInLine` as it does for any converter's `JsonException`.
3. **Text that is not JSON fails before the build.** `JsonElement.ParseValue` throws the serializer's own
   `JsonException` for it, and the converters leave that exception as it is.
4. **The constructors and `Parse` throw `ArgumentException`.** Their callers pass the members as an argument, and the
   refusal's `ParamName` names it (ADR-1573 decision 1).

This record amends ADR-1573 decisions 1 and 3, which name `ArgumentException` for the converters: a key or a set read
through `System.Text.Json` fails with a `JsonException` that carries the `ArgumentException`.

## Options considered

- **Let the `ArgumentException` escape.** Rejected: it breaks the converter contract of `System.Text.Json`, escapes a
  caller's `JsonException` handler and carries no location in the document.
- **A `JsonException` with the serializer's default message and the refusal as its inner exception.** Rejected: the
  outer message, which a log shows first, says only that the value could not be converted, not which member or rule
  refused it.
- **Throw `JsonException` from the build itself.** Rejected: the internal constructor and `ReadKeys` would carry a
  second exception type and a flag that picks it, and the refusal messages would be built in two places.
- **Wrap the refusal in the converters, with its message and the refusal as the inner exception (chosen).** One catch
  per converter; the outer message names the refusal, the serializer locates it, and the inner exception keeps it.

## Consequences

- A caller of `JsonSerializer.Deserialize` catches `JsonException` for every key or set it can't read: text that is
  not JSON, a key without `kty`, a set without `keys`, and a key or a set that carries a private member.
- Code that tests the refusal itself reads it from `InnerException`.
- `Path` names where the refused key or set sits in the document that holds it.
- Smell: a converter in `NCode.Jwk` that lets an `ArgumentException` escape, a `JsonException` from the converters
  without the refusal as its inner exception, or a message that carries a member's value.

## References

- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) —
  the refusal of private members; this record amends its decisions 1 and 3
- [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md) —
  the JWK package and its attribute-bound converters
- `src/NCode.Jwk/JsonWebKeyJsonConverter.cs`, `src/NCode.Jwk/JsonWebKeySetJsonConverter.cs`
- [#59](https://github.com/NCodeGroup/Jose/issues/59) (this decision)
