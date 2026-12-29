# 1733. COSE and CWT decrypt asynchronously, so a recipient key in a key management service unwraps the content key

- **Status:** Accepted (amended by 1739, 1744)
- **Date:** 2026-12-28
- **Deciders:** NCode Group
- **Amends:** 1565, 1637

## Context

[ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md)
decision 8 keeps COSE MAC and encryption synchronous: a COSE recipient unwraps its content key through the
synchronous `TryUnwrapKey`, which refuses a remote key, so a `COSE_Encrypt` addressed to a key whose private half a
key management service holds can't be read, and an encrypted CWT addressed to one can't be validated.
The JWE decoder already unwraps through the key management algorithm's `UnwrapKeyAsync`, which sends a remote key's
ciphertext to its service.

`ICoseSerializer` is a public interface, and `Decrypt` is a synchronous member of it.
`ICwtValidator.ValidateAsync` is already asynchronous and calls it.

## Decision

**`ICoseSerializer` gains two `DecryptAsync` overloads that unwrap a recipient's content key through the key
distribution algorithm's `UnwrapKeyAsync`, so a recipient key held in a key management service unwraps it there, and
the CWT validator calls them.**

1. **Default implementations.** Each overload, one of which writes to an `IBufferWriter<byte>`, mirrors a `Decrypt`
   overload, takes a `CancellationToken`, and by default checks the token and calls its synchronous counterpart, so
   an implementation outside this repository still compiles and behaves as before. The library overrides each.
2. **One unwrap per candidate.** For each recipient and each candidate key, the asynchronous path awaits
   `UnwrapKeyAsync` once. A failure of the algorithm or of the key, a `JoseException`, `CryptographicException`,
   `ArgumentException` or `InvalidOperationException`, which a local algorithm throws for a malformed wrapped key,
   means that the key doesn't yield the content key, as on the synchronous path; cancellation and any other
   exception, such as a transport failure of the service,
   propagate, as the JWE decoder's do
   ([ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md)
   decision 6).
3. **The synchronous members stay and unwrap with local keys only.** `Decrypt` calls `TryUnwrapKey`, which refuses a
   remote key, so a remote key yields no content key there and the message reports `decryption_failed`. A
   `COSE_Encrypt0` has no recipient to unwrap, so its asynchronous path runs the synchronous code. `Verify` keeps
   unwrapping a `COSE_Mac` recipient with local keys only.
4. **The CWT validator.** `ICwtValidator.ValidateAsync` decrypts through `DecryptAsync`, so an encrypted CWT
   addressed to a remote key validates. `ICwtIssuer.Encrypt` stays synchronous:
   wrapping a content key uses a key's public half.
5. **Telemetry.** The new members record `ncode.cose.decrypt.duration`, which therefore covers `Decrypt` and
   `DecryptAsync`, amending decision 1 of
   [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md),
   and start
   their span inside an asynchronous method, as the other asynchronous operations do
   ([ADR-1639](1639-telemetry-with-no-listener-costs-one-check-and-allocates-nothing-and-a-benchmark-of-the-public-operations-shows-it.md)).
   The content key is held in a sensitive rental, and `DecryptAsync` without a writer collects the plaintext in a
   sensitive buffer
   ([ADR-1693](1693-keys-plaintext-and-payloads-are-held-in-sensitive-rentals-or-zeroed-stack-buffers-nonces-and-salts-are-public-and-a-decryption-can-write-to-the-callers-buffer.md)).

## Options considered

- **Make `Decrypt` asynchronous in place.** Rejected: a breaking change for every caller and implementation.
- **Add the members without default implementations.** Rejected: an outside implementation would stop compiling.
- **Block on `UnwrapKeyAsync` inside `Decrypt`.** Rejected: the build bans blocking on a task.
- **Default members that call the synchronous ones, overridden by the library (chosen).** Nothing that compiles
  today breaks.

## Consequences

- Good: a `COSE_Encrypt` addressed to a remote RSA-OAEP key decrypts, and an encrypted CWT addressed to one
  validates.
- Good: the synchronous members keep their behavior, and an implementation of `ICoseSerializer` outside this
  repository keeps compiling.
- Bad: `ICoseSerializer` has two ways to decrypt, and the synchronous one silently skips a remote key.
- Bad: each recipient key that the asynchronous path tries may cost a service call.
- Smell: a call to `Decrypt` in code that may hold a remote key, or a blocking wait on `DecryptAsync`.

## References

- [ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md):
  Signing and content-key unwrapping are asynchronous from the JOSE algorithm to every caller — amended here
- [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md):
  Each token and cryptographic operation records one duration histogram and one span, tagged with its algorithm and
  outcome — amended here
- [ADR-1639](1639-telemetry-with-no-listener-costs-one-check-and-allocates-nothing-and-a-benchmark-of-the-public-operations-shows-it.md):
  Telemetry with no listener costs one check and allocates nothing, and a benchmark of the public operations shows it
- [ADR-1693](1693-keys-plaintext-and-payloads-are-held-in-sensitive-rentals-or-zeroed-stack-buffers-nonces-and-salts-are-public-and-a-decryption-can-write-to-the-callers-buffer.md):
  Keys, plaintext and payloads are held in sensitive rentals or zeroed stack buffers, nonces and salts are public,
  and a decryption can write to the caller's buffer
- RFC 9052, sections 5 and 6
- [#582](https://github.com/NCodeGroup/Jose/issues/582) (this decision)
