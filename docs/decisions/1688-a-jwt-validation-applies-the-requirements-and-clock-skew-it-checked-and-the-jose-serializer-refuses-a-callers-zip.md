# 1688. A JWT validation applies the requirements and clock skew it checked, and the JOSE serializer refuses a caller's zip

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group

## Context

`JwtValidationParameters.Requirements` is a `List<IJwtValidationRequirement>` that the fluent extensions fill, which
[ADR-1686](1686-the-jose-jwt-and-sd-jwt-parameters-and-options-own-their-collections-and-keep-a-json-dictionarys-order.md)
decision 6 leaves outside its copies, and `JwtValidationParameters.ClockSkew` has a setter. The JWT validator refuses
parameters whose clock skews, maximums or replay check would refuse every token or keep a replay entry without an end
([ADR-1588](1588-the-jwt-validator-refuses-a-negative-clock-skew-as-every-other-validator-in-the-product-does.md),
[ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md)
decision 8,
[ADR-1671](1671-a-jwt-policy-no-token-can-pass-is-refused-by-its-builders-by-the-validator-before-it-reads-a-token-and-by-the-aspnet-core-schemes-at-start.md)),
then decodes the token, which runs the caller's `ResolveValidationKeysAsync`, filters the keys by the clock skew and
hands the requirements to its handlers. A callback that adds a requirement or sets the clock skew between the checks
and their use has the validator apply what it never checked ([#309](https://github.com/NCodeGroup/Jose/issues/309)).

The JOSE serializer writes `zip` into a JWE's protected header from `JoseEncryptionOptions.CompressionAlgorithm` when
it compresses the payload, over the members the caller gives for that header. Without a compression algorithm, a
caller's `zip` reaches the token, which then claims a compression its payload lacks, and its recipient inflates
plaintext that was never compressed ([#310](https://github.com/NCodeGroup/Jose/issues/310)). RFC 7516 §4.1.3 confines
`zip` to the protected header, and the serializer refuses to read a JWE that names it in an unprotected header
([ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md)
decision 6).

## Decision

**A JWT validation reads the parameters' requirements and clock skew once, when it starts, and checks and applies only
what it read; the JOSE serializer writes `zip` from the compression algorithm alone and refuses a header of the
caller's that names it.**

1. **One read per validation.** The validator copies `Requirements` into a read-only collection and reads `ClockSkew`
   before its checks. It checks that copy and that value, filters the decryption and validation keys with that value
   and hands that copy to the handlers as `JwtValidationContext.Requirements`. A requirement added or removed, or a
   clock skew set, during a validation counts from the next validation, which checks it.
2. **`zip` is the serializer's own.** The serializer refuses, with a `JoseException` and before it uses any key, a JWE
   whose `ProtectedHeaders`, `SharedUnprotectedHeaders` or a recipient's `Headers` names `zip`, in every serialization
   and whatever `CompressionAlgorithm` holds. The one check covers the unprotected headers of ADR-1611 decision 6.

## Options considered

- **(a) Lock the parameters during a validation.** Rejected: one parameters object serves concurrent validations,
  which a lock would serialize, and a `List<T>` can't refuse a change.
- **(b) Copy `Requirements` when it is set, as ADR-1686 does for the other collections.** Rejected: it is a get-only
  list that the fluent extensions fill after the parameters are built.
- **(c) Copy the requirements and read the clock skew once per validation.** Chosen: it costs one small copy per
  validation.
- **(d) Refuse a caller's `zip` only without a compression algorithm.** Rejected: with one, the serializer writes over
  the caller's value, so two settings would name one header; one rule is simpler to state and to check.
- **(e) Drop a caller's `zip`.** Rejected: a caller who meant to compress would get an uncompressed token unawares.
- **(f) Refuse every caller's `zip`.** Chosen.

## Consequences

- What the validator checks is what it applies, whatever a callback does to the parameters during a validation.
- A caller compresses a JWE through `CompressionAlgorithm` alone, and a token's `zip` names the compression its payload
  carries.
- Smell: a read of `parameters.Requirements` or `parameters.ClockSkew` in the JWT validator after its checks, or a
  header member the serializer writes that a caller's header can also set.

## References

- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs`, `src/NCode.Jose/JoseSerializer.Jwe.cs`
- [ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md):
  A JWE payload decompresses only up to a configured limit, and a failed decompression is an error of its own
  — the `zip` header and its decompression
- [ADR-1686](1686-the-jose-jwt-and-sd-jwt-parameters-and-options-own-their-collections-and-keep-a-json-dictionarys-order.md):
  The JOSE, JWT and SD-JWT parameters and options own their collections and keep a JSON dictionary's order
  — the parameters and options own their collections
- RFC 7516 §4.1.3 (the `zip` header)
- [#309](https://github.com/NCodeGroup/Jose/issues/309), [#310](https://github.com/NCodeGroup/Jose/issues/310)
