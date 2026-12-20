# 1611. A JWE payload decompresses only up to a configured limit, and a failed decompression is an error of its own

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

A JWE whose protected header names `"zip": "DEF"` carries its payload compressed with DEFLATE (RFC 7516 §4.1.3,
RFC 1951), and its recipient inflates the decrypted plaintext once the authentication tag verifies (RFC 7516 §5.2,
step 17). DEFLATE inflates its input up to about a thousand times, so a JWE of a few kilobytes can inflate to
gigabytes. The tag doesn't keep such a JWE out: anyone who holds a recipient's public key builds one with a valid tag
through `RSA-OAEP` or `ECDH-ES`. An inflater with no limit hands that sender the recipient's memory and processor time,
and DEFLATE data that isn't valid surfaces as the framework's `InvalidDataException`, which no caller of a JOSE library
expects. Go JOSE answered the same attack (CVE-2024-28180, GHSA-c5q2-7r4c-mv6g, read 2026-12-12) by refusing a
payload that inflates past 250 kB or ten times its compressed size, whichever is larger.

The product bounds what a received message can demand elsewhere with limits an options class holds and a validator
checks when the host starts, such as `CoseOptions.MaxMessageSizeBytes`, 1 048 576 bytes by default
([ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)),
and `SdJwtOptions.MaxDisclosureCount`
([ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md)).
`JoseSerializerOptions` holds the JOSE serializer's settings.

[ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)
makes every failure of a JWE decryption that depends on the encrypted key, the ciphertext or the tag one
`JoseEncryptionException` with no cause visible, so a failed key unwrap reads like a failed tag (RFC 7516 §11.5).
Decompression comes after both: it runs only on plaintext whose tag verified.

## Decision

**Decrypting a compressed JWE writes at most `JoseSerializerOptions.MaxDecompressedSizeBytes` bytes of payload,
1 048 576 by default, and refuses a payload that decompresses to more, or that isn't valid data for its compression
algorithm, with a `JoseDecompressionException` that ends the decode.**

1. **The limit is an option of the serializer.** `JoseSerializerOptions.MaxDecompressedSizeBytes` defaults to
   1 048 576 bytes, the same as COSE's message limit. A host that decrypts larger payloads raises it with
   `Configure<JoseSerializerOptions>`. `AddJoseLibrary()` registers a validator that refuses a value below 1 when the
   host starts, as `CoseOptionsValidator` refuses a COSE limit.
2. **The serializer enforces it, whatever the algorithm.** It hands the compression algorithm an internal
   `DecompressionLimitWriter` over the payload writer, which throws once the bytes written would pass the limit, so
   inflating stops at the first write past it. `CompressionAlgorithm.Decompress` keeps its signature, and an algorithm
   a package registers is bounded the same way.
3. **Only decompressed output is limited.** A payload without `zip` is the size of its ciphertext, which the caller
   already holds.
4. **A failed decompression is an exception of its own.** A payload past the limit, and an `InvalidDataException` from
   the algorithm, which it keeps as its inner exception, throw a `JoseDecompressionException` from
   `NCode.Jose.Abstractions`. It derives from `JoseEncryptionException`, so a caller that catches decryption errors
   catches it, and one that tells a decompression bomb from a wrong key catches its type. The JWT validator names that
   type among the failures of a key, as it names every failure's type
   ([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)
   decision 6).
5. **It ends the decode.** In the JSON serialization, a recipient that the key doesn't decrypt is skipped, but every
   recipient shares the ciphertext, so a payload that fails to decompress is no recipient's failure and ends the decode
   at once. The caller's payload writer may hold part of the payload, as after any failed decode.
6. **It is outside ADR-1282's single failure.** Only plaintext whose tag verified reaches decompression, and only a
   holder of its content key can produce such plaintext, so the exception tells nothing about a key or a ciphertext.
   Only the protected header, which the tag covers, turns decompression on: the JSON serialization refuses a JWE that
   names `zip` in its shared or a recipient's unprotected header with a `JoseException`, before any key is used
   (RFC 7516 §4.1.3), so no one who changes a token in transit can make a recipient decompress.

## Options considered

- **(a) No limit.** Rejected: a JWE of a few kilobytes takes as much memory as its sender chooses.
- **(b) A fixed limit in `DeflateCompressionAlgorithm`.** Rejected: a host can't change it, and an algorithm a package
  registers would have none.
- **(c) A limit parameter on `CompressionAlgorithm.Decompress`.** Rejected: every algorithm must then enforce it
  itself, and one that doesn't is unbounded; a writer that the serializer owns bounds them all.
- **(d) A limit relative to the compressed size, as Go JOSE's.** Rejected: a ratio admits any size for a large enough
  ciphertext, and a fixed number bounds a decode's memory however the JWE is built.
- **(e) A smaller default, such as Go JOSE's 250 kB.** Rejected: a JWE payload is often a JWT of a few kilobytes, but
  the library also encrypts other content, and the product's COSE limit is 1 048 576 bytes; a host that wants less
  sets less.
- **(f) A plain `JoseEncryptionException` with a message of its own.** Rejected: a caller would have to match message
  text, and the JSON serialization's recipient loop would take it for a recipient's failure.
- **(g) The serializer's option, a writer that enforces it and an exception type of its own.** Chosen.

## Consequences

- A decompression bomb costs a recipient at most the limit and one buffer that the payload writer hands out.
- A host that decrypts payloads larger than 1 048 576 bytes raises the limit.
- A caller tells a payload that failed to decompress from a key that failed to decrypt by the exception's type.
- `DeflateCompressionAlgorithm.Decompress` inflates from a copy of the compressed payload in a sensitive pooled
  stream, pinned and zeroed as decrypted plaintext is
  ([ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)
  decisions 3 and 9), so it reads the payload through no `unsafe` pointer
  ([ADR-1612](1612-no-project-of-the-product-allows-unsafe-code-and-a-build-guard-refuses-one-that-does.md)).
  Measured against inflating through a pointer over the payload, the copy makes inflating JSON-like text compressed
  at `CompressionLevel.Optimal` about 5% slower at 1 KiB, 17% at 64 KiB and 7% at 1 MiB (BenchmarkDotNet 0.15.8 on
  the current LTS), and its cost follows the compressed size, which the ciphertext bounds and the limit doesn't: above
  `SecureMemoryPool<byte>.PageSize`, 4096 bytes, the copy is a fresh pinned allocation of that size, 10 KB for the
  64 KiB payload and 158 KB for the 1 MiB one.
- Smell: code that inflates a JWE payload into a writer without the limit writer.

## References

- `src/NCode.Jose/Algorithms/Compression/DecompressionLimitWriter.cs`, `src/NCode.Jose/JoseSerializer.Jwe.Decrypt.cs`,
  `src/NCode.Jose/JoseSerializerOptions.cs`, `src/NCode.Jose/JoseSerializerOptionsValidator.cs`
- [ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md):
  The JOSE library implements neither none nor RSA1_5, and a failed JWE decryption reveals no cause
  — a failed JWE decryption reveals no cause
- [ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family over System.Formats.Cbor and the family's keys and algorithms
  — the COSE limits
- RFC 1951 (DEFLATE), RFC 7516 §4.1.3 and §5.2 (the `zip` header and its decompression)
- [GHSA-c5q2-7r4c-mv6g](https://github.com/advisories/GHSA-c5q2-7r4c-mv6g) (Go JOSE's decompression limit)
- [#112](https://github.com/NCodeGroup/Jose/issues/112) (cover or remove the unsafe code for `dynamic_analysis_unsafe`)
