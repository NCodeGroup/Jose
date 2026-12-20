# 1563. A NumericDate and a whole number a remote party sends are read strictly through the readers of NCode.Jose.Json

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

RFC 7519 §2 defines a `NumericDate` as a JSON number of seconds since `1970-01-01T00:00:00Z` (UTC, ignoring leap
seconds) and allows non-integer values. A JWT's time claims (`exp`, `nbf`, `iat`), a DPoP proof's `iat` (RFC 9449), an
SD-JWT Key Binding JWT's `iat` (RFC 9901) and a CWT's time claims (RFC 8392) are `NumericDate`s, and each arrives from
outside the trust boundary. Reading them ad hoc creates three classes of defect:

- **Faulting on range.** `DateTimeOffset.FromUnixTimeSeconds` throws `ArgumentOutOfRangeException` outside
  `[-62135596800, 253402300799]`. A DPoP proof is signed by a key the client chooses, so any caller can send
  `iat: 99999999999999` and turn a rejected proof into an unhandled error.
- **Rejecting valid values.** Reading a `NumericDate` as a `long` rejects a fractional value that RFC 7519 permits.
- **Failing open.** A validator that treats a present but unreadable `nbf` or `exp` as absent ignores it: an unparseable
  `nbf` lets a token be used early, and an unparseable `exp` never expires when expiry is not required. A validator that
  reads time claims through a lenient date accessor also accepts date strings, which are not `NumericDate`s, and
  compares an offset-bearing string's local ticks against a UTC clock.

JSON has one number type ([RFC 8259 §6](https://datatracker.ietf.org/doc/html/rfc8259#section-6)): the texts `60`,
`60.0` and `6e1` are one value, and how a sender writes it is the sender's choice. `JsonElement.TryGetInt32` and the
serializer's `int` handling accept only the integer form, so a whole number a remote party writes as `60.0`, such as a
lifetime in seconds, fails although it is a whole number. A reader must still not invent a value the sender never
stated: a fraction such as `60.5`, a string and a number outside the `int` range are not a whole count.

This record holds the readers and their strictness of
[NCodeGroup/identity ADR-1123](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1123-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-shared-readers.md),
read at `v0.7.4` on 2026-12-05, and the rule that the product's own code reads through them.

## Decision

**Every `NumericDate` and every whole number a remote party sends is read through one strict, range-guarded reader in
`NCode.Jose.Json`, and a present but invalid value fails closed.**

1. **Conversions on `DateCoercion`.** `TryFromNumericDate(long, out DateTimeOffset)` and
   `TryFromNumericDate(double, out DateTimeOffset)` convert integer or fractional seconds to a UTC `DateTimeOffset` at
   tick precision. `TryParseNumericDate(string?, out DateTimeOffset)` parses the JSON-number text a claim value or a
   parameter carries: a sign, a fraction and an exponent, and no whitespace, thousands separators or dates. Each returns
   `false`, and never throws, for a value that is not finite or lies outside the `DateTimeOffset` range.
2. **Strict JSON readers.** The `JsonElement` extension members `TryGetNumericDate(out DateTimeOffset)` and
   `TryGetPropertyNumericDate(string, out DateTimeOffset)` accept only a JSON number, never a string. The loosely typed
   readers, `TryGetValue<T>` on `JsonElement` and `ObjectGraphExtensions`, convert a JSON number to a date through the
   same conversions.
3. **Whole numbers.** The `JsonElement` extension members `TryGetWholeInt32(out int)` and
   `TryGetPropertyWholeInt32(string, out int)` check `ValueKind`, accept the integer form, and otherwise accept a value
   that `TryGetDecimal` reads, that `decimal.Truncate` leaves unchanged and that lies in the `int` range. They refuse a
   non-zero fraction, a value outside the `int` range, a JSON string such as `"60"` and every other value kind, and
   never throw. The test is in `decimal`, not `double`, so `60.0000000000000001` is refused where a `double` would round
   it to 60.
4. **A public converter.** `WholeInt32JsonConverter : JsonConverter<int>` applies the same rule to a serialized `int` or
   `int?` member, writes a JSON integer and fails with `JsonException`. It is public in `NCode.Jose.Json`, a foundation
   package any package of the product may reference
   ([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
   decision 3), because production assemblies never use cross-assembly `InternalsVisibleTo`
   ([project-template ADR-0104](project-template/0104-no-cross-assembly-internalsvisibleto.md)).
5. **The product's reads fail closed.** Every `NumericDate` the product reads from a token or a proof goes through these
   readers, and a time claim that is present must be valid: `TokenLifetimeRequirementHandler` fails a JWT whose `nbf`,
   `iat` or `exp` is present but not a valid `NumericDate` with `invalid_lifetime`; the DPoP proof service refuses a
   proof without a valid `iat`; the SD-JWT verifier refuses a Key Binding JWT without a valid `iat`; and the CWT claims
   reader refuses a present `exp`, `nbf` or `iat` that is not a `NumericDate`.
6. **No other reader.** A whole number a remote party sends as a JSON number, such as a lifetime in seconds, is read
   through `TryGetWholeInt32`, `TryGetPropertyWholeInt32` or `WholeInt32JsonConverter`, never through
   `JsonElement.TryGetInt32` or the serializer's default `int` handling. A header that its specification defines as a
   positive JSON integer, such as PBES2's `p2c` (RFC 7518 §4.8.1.2), is read in that integer form.
7. **Tool-enforced.** `DateTimeOffset.FromUnixTimeSeconds` and `DateTimeOffset.FromUnixTimeMilliseconds` are banned in
   shipping code (RS0030), so no site reintroduces the throwing conversion
   ([ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
   decision 4).

## Options considered

- **Catch `ArgumentOutOfRangeException` at each site.** Rejected: the policy stays scattered, every site must remember
  the guard, and it does nothing for fractional values or a validator that fails open.
- **Read time claims through `TryGetValue<DateTimeOffset>`.** Rejected for time claims: it is range-guarded, but it
  parses date strings leniently, accepting input that is not a `NumericDate` and comparing local ticks for an
  offset-bearing string.
- **Integer seconds only.** Rejected: it refuses values RFC 7519 allows.
- **Round or truncate a fraction.** Rejected: it invents a whole number the sender never stated.
- **`TryGetDouble` for the whole-value test.** Rejected: binary rounding accepts `60.0000000000000001` as 60.
- **Accept numeric strings such as `"60"`.** Rejected: the specifications send a JSON number, and a string is not a
  `NumericDate` either.
- **Widen `TryGetValue<int>`.** Rejected: it silently changes the result for every existing caller.
- **A private reader per package.** Rejected: two copies of one rule.
- **One shared set of strict readers in `NCode.Jose.Json` (chosen).**

## Consequences

- A hostile time value produces the protocol's own rejection, never an unhandled error.
- A JWT with an unreadable `nbf`, `iat` or `exp` is rejected.
- A fractional `NumericDate` is accepted everywhere, with its sub-second precision kept.
- A whole number written as `60.0` or `6e1` reads as 60, and a value that is not a whole number in the `int` range is
  refused.
- Smell: a time claim read through `TryGetValue<DateTimeOffset>` or `DateTimeOffset.FromUnixTimeSeconds`, a whole
  number a remote party sends as a JSON number read through `JsonElement.TryGetInt32` where its specification does not
  define it as a JSON integer, or a present but invalid time claim treated as absent.

## References

- [NCodeGroup/identity ADR-1123](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1123-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-shared-readers.md)
  — the readers and their strictness, split from it
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the Unix-time bans
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — foundation packages
- [project-template ADR-0104](project-template/0104-no-cross-assembly-internalsvisibleto.md) — no cross-assembly
  `InternalsVisibleTo`
- `src/NCode.Jose.Json/DateCoercion.cs`, `src/NCode.Jose.Json/JsonElements.cs`,
  `src/NCode.Jose.Json/ObjectGraphExtensions.cs`, `src/NCode.Jose.Json/WholeInt32JsonConverter.cs`
- `src/NCode.Jwt/Validation/Handlers/TokenLifetimeRequirementHandler.cs`,
  `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs`, `src/NCode.Jwt.SdJwt/Verification/DefaultSdJwtVerifier.cs`,
  `src/NCode.Cwt/Claims/CwtClaimsReader.cs`
- [RFC 7519 §2 — `NumericDate`](https://datatracker.ietf.org/doc/html/rfc7519#section-2)
- [RFC 9449 §4.3 — DPoP proof `iat`](https://datatracker.ietf.org/doc/html/rfc9449#section-4.3)
- [RFC 8259 §6 — Numbers](https://datatracker.ietf.org/doc/html/rfc8259#section-6)
- [RFC 7518 §4.8.1.2 — `p2c`](https://datatracker.ietf.org/doc/html/rfc7518#section-4.8.1.2)
- [#17](https://github.com/NCodeGroup/Jose/issues/17) (this decision)
