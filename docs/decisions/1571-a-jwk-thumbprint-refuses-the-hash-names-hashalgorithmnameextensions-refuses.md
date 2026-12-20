# 1571. A JWK thumbprint refuses the hash names HashAlgorithmNameExtensions refuses

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group
- **Amends:** 1119, 1555

## Context

A JSON Web Key thumbprint (RFC 7638) identifies a key: it derives a `kid` and binds a token to its key, as the `jkt`
confirmation of DPoP does (RFC 9449). Its hash must resist collisions, and MD5's collision resistance is broken
(RFC 6151). [ADR-1555](1555-a-hash-algorithm-is-the-frameworks-hashalgorithmname-and-an-encoding-chosen-by-name-is-a-registered-strategy.md)
decision 3 has `HashAlgorithmNameExtensions` refuse an empty name, `MD5` and a name the platform does not implement
with an `ArgumentException` that names the algorithm, and leaves `JsonWebKey.ComputeThumbprint` out: `NCode.Jwk` is
the foundation package that `NCode.Jose.Abstractions` depends on, so it cannot call `HashAlgorithmNameExtensions`,
and it hashes with `IncrementalHash`, which computes an MD5 digest and reports an empty or unimplemented name with its
own exceptions. On Windows such a `CryptographicException` reads `Unknown error (0xc1000225)` and does not name the
algorithm (read 2026-12-05).
[ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)
decision 13 has `ComputeThumbprintUri(HashAlgorithmName)` throw `NotSupportedException` for every hash outside its
map of registry names, MD5 included.

## Decision

**`JsonWebKey.ComputeThumbprint` and `ComputeThumbprintUri` refuse the hash names `HashAlgorithmNameExtensions`
refuses, with the same `ArgumentException`.**

1. **Refused names.** `ComputeThumbprint(HashAlgorithmName)` and the `ComputeThumbprintUri` overloads that take a
   `HashAlgorithmName` refuse a null or empty name and `MD5`, compared ordinally ignoring case, before any other
   check, with an `ArgumentException` whose parameter is `hashAlgorithmName` and whose message,
   `The <name> hash algorithm is not supported.`, names the algorithm.
   ADR-1555 decision 3's exception for thumbprints does not apply: a thumbprint refuses the names
   `HashAlgorithmNameExtensions` refuses.
2. **Unimplemented names.** A `CryptographicException` or `PlatformNotSupportedException` from `IncrementalHash`
   becomes the same `ArgumentException`, with the framework's exception as its inner exception.
3. **The registry map comes second.** `ComputeThumbprintUri(HashAlgorithmName)` throws the `NotSupportedException` of
   ADR-1119 decision 13 only for a permitted name outside its map, so `MD5` is refused as an argument there too.
4. **A copy, not a shared member.** `NCode.Jwk` keeps its own copy of the check; the two copies refuse the same names
   with the same message.

## Options considered

- **Hash every name the platform implements.** Rejected: an MD5 thumbprint lets two keys share the identity that
  binds tokens to a key.
- **A public check in `NCode.Jwk` that `HashAlgorithmNameExtensions` calls.** Rejected: it puts a hash policy on the
  public surface of the key model, a contract kept for a three-line check.
- **Refuse MD5 and leave an unimplemented name to the framework.** Rejected: a caller handles two exception types for
  one mistake, and the framework's message does not name the algorithm.
- **The same refusal as `HashAlgorithmNameExtensions`, copied (chosen).**

## Consequences

- No thumbprint, thumbprint URI, DPoP `jkt` or derived `kid` the product computes uses MD5.
- A caller handles one `ArgumentException` for every hash name a thumbprint cannot use.
- A change to the refused names changes both copies, in `HashAlgorithmNameExtensions` and in `JsonWebKey`.
- Smell: a hash computed for an identifier through `IncrementalHash` or `CryptographicOperations` without the
  refused-name check.

## References

- [ADR-1555](1555-a-hash-algorithm-is-the-frameworks-hashalgorithmname-and-an-encoding-chosen-by-name-is-a-registered-strategy.md):
  A hash algorithm is the framework's HashAlgorithmName, and an encoding chosen by name is a registered strategy
  — the refused names; decision 3 amended
- [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md): A
  DI-free JWK package models keys, sets and thumbprints, and key types register their rules
  — the JWK package and its thumbprints; decision 13 amended
- [RFC 6151](https://www.rfc-editor.org/rfc/rfc6151) — MD5's security considerations
- [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) — JSON Web Key thumbprints
- [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) — DPoP and its `jkt` confirmation
- `src/NCode.Jwk/JsonWebKey.cs`, `src/NCode.Jose.Abstractions/Algorithms/HashAlgorithmNameExtensions.cs`
- [#21](https://github.com/NCodeGroup/Jose/issues/21) (this decision)
