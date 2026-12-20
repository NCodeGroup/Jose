# 1700. A JOSE message whose algorithm doesn't accept the key is refused with a JoseInvalidAlgorithmException before the key is used

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** NCode Group
- **Amends:** 1282, 1389

## Context

`IJoseSerializer.DecodeAsync`, `DeserializeAsync` and `VerifyJws` take the caller's key and the algorithm that the
message's own header names in `alg`. The sender writes that header, so a message can name an algorithm that the key's
type, size or curve doesn't suit: `PS256` or `ES256` for a symmetric key, `HS256` for an RSA or elliptic-curve public
key, `ES384` for a P-256 key, or `RSA-OAEP-256`, `ECDH-ES` or `dir` for a key of another type. Using a key with an
algorithm it wasn't made for is the algorithm confusion that RFC 8725 §3.1 warns of, and every such message must fail.

[ADR-1690](1690-the-public-api-names-each-concept-one-way-and-its-types-signatures-and-failures-follow-one-set-of-rules.md)
decision 8 has a member that decodes, verifies or decrypts a message throw an exception derived from `JoseException`
when the message fails, and an `ArgumentException` only for an argument that breaks the member's contract.
[ADR-1692](1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)
decision 3 has the `jose` fuzz target refuse every other exception. Yet a JWS whose algorithm doesn't accept the key
reaches the algorithm, whose own check of its key throws an `ArgumentException` for the parameter `secretKey`, and
[ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)
decides that a JWE decryption key that doesn't fit the algorithm is an `ArgumentException`, "a configuration error that
depends only on the caller's key, never on the token", as
[ADR-1389](1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md)
decision 11 reports it. The key is a valid argument, though: which algorithm it meets is the message's choice.

`KeyedAlgorithm.IsKeyCompatible` is the one rule by which an algorithm judges a key: its type, its size and, for a key
type on curves, its curve, with any check an algorithm adds, such as a key agreement that must serve the key
(ADR-1389). The JWE decryption-key check already asks it, and the COSE serializer and the credential selector ask it
before they use a key.

## Decision

**Before the serializer uses the caller's key with the algorithm a JWS's or a JWE's header names, it asks that
algorithm's `IsKeyCompatible`, and refuses a key the algorithm doesn't accept with a `JoseInvalidAlgorithmException`
whose message is `The key is not compatible with the algorithm '<name>'.`, where `<name>` is the registered algorithm's
name.**

1. **One check, before the key is used.** The JWS check comes right after the algorithm is looked up, before the
   signature's size, which the algorithm computes from the key's size, is checked; the JWE check comes before the
   content key is unwrapped. Both run in the compact and in the JSON serialization.
2. **The message fails, not the argument.** The exception derives from `JoseException`, as ADR-1690 decision 8 asks of
   a message that fails, and it is the `JoseInvalidAlgorithmException` that an algorithm no package registered, a
   disabled algorithm and a remote key that can't sign with its algorithm already throw. A caller that catches
   `JoseException` refuses the message instead of failing as for a programming error.
3. **The message holds no key material.** It names the algorithm alone: never the key, its identifier or its type.
4. **The check reveals nothing about a ciphertext.** It reads only the caller's key and the header's algorithm, never
   the encrypted key, the ciphertext or the tag, so a JWE still fails with one `JoseEncryptionException` for every
   failure that depends on them (RFC 7516 §11.5, ADR-1282).
5. **A JSON serialization goes on to its next signature or recipient.** A signature or recipient whose algorithm doesn't
   accept the key is skipped, as one that is malformed is, and a message with none that the key serves fails with a
   `JoseIntegrityException` or a `JoseEncryptionException`.
6. **An algorithm's own checks stay.** A `SignatureAlgorithm` or `KeyManagementAlgorithm` that a caller uses directly
   still throws `ArgumentException` for a key it doesn't accept, since there the key is the caller's argument.

This record amends rule 1 of ADR-1282's "A failed JWE decryption reveals no cause", "The key is checked first", whose
misfit is the `JoseInvalidAlgorithmException` of decision 2 here, and ADR-1389 decision 11, which reports such a key
the same way.

## Options considered

- **Keep the `ArgumentException`.** Rejected: a caller that refuses every message with `JoseException` fails on a
  message that names another algorithm as on a programming error, and the fuzz harness has to let it pass.
- **Throw a `JoseIntegrityException` for a JWS and a `JoseEncryptionException` for a JWE.** Rejected: the signature is
  never checked and nothing is decrypted, so the failure isn't one of integrity or of decryption, and a caller
  couldn't tell a key that doesn't serve the algorithm from a tampered message.
- **Refuse a JWS key in each algorithm's `Verify` with a `JoseException`.** Rejected: `Verify` is also called with a
  caller's own key and algorithm, where the misfit is the argument's, and the serializer checks the signature's size
  with the key before it calls `Verify`.
- **One check with `IsKeyCompatible` in the serializer, refused with `JoseInvalidAlgorithmException` (chosen).** One
  rule judges the key, every serialization reaches it, and the message names only the algorithm.

## Consequences

- `IJoseSerializer.DecodeAsync`, `DeserializeAsync` and `VerifyJws` throw `JoseInvalidAlgorithmException` for a message
  whose algorithm doesn't accept the key, which the tests `DecodeAsync_WhenTheJwsAlgorithmDoesNotSuitTheKey_…` and
  `DecodeAsync_WhenTheJweAlgorithmDoesNotSuitTheKey_…` in `tests/NCode.Jose.Tests/JoseSerializerTests.cs` prove.
- The fuzz harness's `KnownFindings` names no exception for such a message.
- A configuration whose key never fits its algorithm fails each message with a `JoseException`; its message names the
  algorithm, so the configuration is still found.
- Smell: a decode path that uses the caller's key before `IsKeyCompatible` accepts it, or a refusal whose message names
  the key.

## References

- [ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md) —
  a failed JWE decryption reveals no cause, amended here
- [ADR-1389](1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md):
  One algorithm name serves every key type and curve it declares, and ECDH-ES agreements are registered
  — decision 11, the decryption key check, amended here
- [ADR-1690](1690-the-public-api-names-each-concept-one-way-and-its-types-signatures-and-failures-follow-one-set-of-rules.md):
  The public API names each concept one way, and its types, signatures and failures follow one set of rules
  — decision 8, the failures
- [ADR-1692](1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md):
  The parsers of untrusted input are fuzzed with SharpFuzz and libFuzzer, and only a documented failure refuses an input
  — decision 3, the fuzz targets' documented failures
- RFC 8725 §3.1 — algorithm verification; RFC 7516 §11.5 — the JWE's failures
- `src/NCode.Jose/JoseSerializer.cs`, `src/NCode.Jose/JoseSerializer.Jws.Verify.cs`,
  `src/NCode.Jose/JoseSerializer.Jwe.Decrypt.cs`
- [#376](https://github.com/NCodeGroup/Jose/issues/376) (this decision)
