# 1567. Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings

- **Status:** Accepted (amended by 1572, 1573, 1693, 1713)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

[project-template ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) and
[project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
set the rules for binary data: spans and writers, rented buffers, and secrets in pinned, pooled buffers zeroed on
dispose. ADR-0156 decision 8 has a project that handles secrets take those buffers from NCode.Buffers. The product
handles keys, passwords, nonces and plaintext throughout, so it needs one concrete way to apply the rules, in which
sensitivity is a decision at every rental rather than an afterthought.

Text is the second force. `Encoding.UTF8` and `Encoding.ASCII` are lenient: an unencodable character becomes `?` and an
invalid byte sequence becomes U+FFFD, silently. In a protocol library that turns a malformed input into a different,
valid-looking one, and two distinct inputs can then collide:

- The compact `b64=false` JWS signing input (RFC 7797) encodes the payload; with a lenient ASCII encoding, non-ASCII
  payload characters would be signed as `?`.
- The DPoP `ath` claim (RFC 9449) hashes the access token; with a lenient ASCII encoding, `accéss-token` would hash like
  `acc?ss-token`.

Binary text is the third. JOSE carries binary values as unpadded base64url (RFC 7515 §2), and a lenient decoder accepts
padding, whitespace and non-zero trailing bits, so several texts decode to one value.

This record holds decision 12 of
[NCodeGroup/identity ADR-1266](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1266-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md),
read at `v0.7.4` on 2026-12-05, and its buffer and encoding rules, decisions 1 to 11, for the product's code.

## Decision

**Binary data is rented from NCode.Buffers' `BufferFactory`, with its sensitivity stated at the call. Text becomes
bytes, and bytes become text, only through a strict encoding, and binary text only through NCode.Buffers'
`BinaryTextEncoding`.**

### Buffers

1. **One source of buffers.** The product applies project-template ADR-0112's and ADR-0156's rules through
   `NCode.Buffers` (`BufferFactory`, `SecureMemoryPool<T>`, `SecureEncoding`, `GetSpanLease`), which builds on
   `Nerdbank.Streams`; both are allowed packages of the product
   ([ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
   decision 6).
2. **Every pooled buffer comes from `BufferFactory`** (`Rent`, `CreatePooledBufferWriter`,
   `CreateContiguousBufferWriter`, `CreatePinnedArray`), and an array-backed writer whose output is never secret and
   outlives the writer, such as the protected form of key material, comes from `CreateArrayBufferWriter`. Code outside
   a test project never takes a buffer from a bare `ArrayPool<T>.Shared`,
   `MemoryPool<T>.Shared` or `SecureMemoryPool<T>.Shared`, `new ArrayBufferWriter<T>` or `new Sequence<T>`, so
   sensitivity is an argument at every rental. `BannedSymbols.Buffers.txt` bans them with `RS0030` in every project
   that is not a test project (ADR-1549 decision 4); a test project may build its own fixtures with them.
3. **Sensitivity.** `isSensitive: true` rents from the pinned `SecureMemoryPool<T>`, zeroed when returned. It is always
   used for keys, passwords, nonces, decrypted JWE plaintext and a payload serialized or compressed before encryption.
   `isSensitive: false` delegates to `MemoryPool<T>.Shared`. Sensitive text is encoded once with `SecureEncoding`.
4. **Contiguous spans.** A consumer that needs one contiguous span of a `ReadOnlySequence<T>`, such as a cryptographic
   primitive or a base64url codec, takes `GetSpanLease(isSensitive:)`, which returns the single segment without
   copying and otherwise a pooled copy. Any other consumer reads segment by segment.
5. **Hot paths.** A hot-path primitive, such as the field, scalar and group arithmetic of `NCode.Jose.EdDsa`, trades
   readability for speed only as project-template ADR-0112 rule 7 allows, justified by a benchmark
   ([ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).

### Text

6. **Strict encodings only.** All text-to-bytes and bytes-to-text conversion goes through
   `NCode.Buffers.SecureEncoding.UTF8` or `.ASCII`, or through a strict constructor (`throwOnInvalidBytes: true`,
   `throwOnInvalidCharacters: true`) for another encoding. A strict encoding throws on input it cannot represent, and an
   inbound path maps the exception to its protocol error rather than substituting a character.
7. **No implicit encoding.** An overload that takes no encoding is not used.
8. **The ban.** `BannedSymbols.Encoding.txt` bans with `RS0030` the lenient `Encoding` properties (`UTF8`, `ASCII`,
   `Unicode`, `BigEndianUnicode`, `UTF32`, `Latin1`, `Default`), `GetEncoding`, the lenient encoding constructors, and
   the file, stream, reader, writer and HTTP-content overloads that take no encoding, in every project, tests included
   (ADR-1549 decision 4). Tests are bound too, so they never pass on input the product rejects; a test that needs
   UTF-16 or a byte-order mark builds a strict encoding explicitly.

### Rental helpers

9. **Rental helpers.** A buffer that is filled at once is rented through the helper for its source:
   `BufferFactory.RentRandom` for random bytes, `RentBytes` and `RentChars` on a strict `Encoding` for text, and
   `BinaryTextEncoding.RentDecoded` and `RentEncoded` for Base64, base64url and hexadecimal text, never a `Rent`
   followed by such a fill. A writer whose data is read as one span is
   `BufferFactory.CreateContiguousBufferWriter(isSensitive:)`; a stream over one pooled buffer is
   `CreatePooledStream(isSensitive:)`; sensitive text is built in a `PooledTextBuilder`; and a secret held in a field,
   an auto-property's backing field included, is a `Secret<T>`, which never prints it. `BannedSymbols.Buffers.txt`
   bans `RandomNumberGenerator.GetBytes(int)` in every project that is not a test project. Random bytes that are used
   only as text are `BinaryTextEncoding.CreateRandomString`, which ADR-1713 records.

### Binary text

10. **One binary-text API.** Base64, base64url and hexadecimal text is encoded, decoded, validated and sized only
    through NCode.Buffers' `BinaryTextEncoding`, and base64url only in `BinaryTextFormat.Base64UrlStrict`
    ([NCodeGroup/Buffers ADR-1031](https://github.com/NCodeGroup/Buffers/blob/v5.7.1/docs/decisions/1031-a-strict-base64url-format-decodes-only-the-canonical-unpadded-text-jose-requires.md),
    [NCodeGroup/Buffers ADR-1035](https://github.com/NCodeGroup/Buffers/blob/v5.7.1/docs/decisions/1035-binary-text-helpers-cover-spans-utf-8-validation-sizing-and-public-strings-and-arrays.md)),
    which accepts only the canonical unpadded alphabet of RFC 4648 §5 and RFC 7515 §2, refuses padding, whitespace, a
    one-character remainder and non-zero trailing bits, and encodes the same text it accepts. Its members take char
    and UTF-8 text, decode into a caller's span, a writer or a rental, and return a `string` or a `byte[]` only for a
    public value. A `Try…` member returns `false` only for a short destination; invalid text throws `FormatException`
    with the destination zeroed, and each call site maps it to its own error. `BinaryTextFormat.HexUpper` and
    `BinaryTextFormat.HexLower` decode hexadecimal digits in either case; the name chooses only the case that encoding
    writes. `BannedSymbols.Encoding.txt` bans every member of `System.Buffers.Text.Base64Url` and
    `System.Buffers.Text.Base64`, every Base64 and hexadecimal member of `System.Convert`, and
    `BinaryTextFormat.Base64Url`, which accepts padding and whitespace, in every project, tests included, and no site
    takes ADR-1549 decision 4's exception for them. A test that checks that non-canonical text is refused, such as text
    with padding, whitespace or non-zero trailing bits, writes that text as a literal.

## Options considered

- **Lenient defaults with review at each call.** Rejected: a reviewer's attention is not a control, and the defect
  recurs wherever text becomes bytes.
- **Ban lenient encodings only in shipping projects.** Rejected: a test that passes on input the product rejects proves
  nothing, so tests are bound too.
- **A decoder of the product's own over the .NET codecs.** Rejected: it repeats the rules
  `BinaryTextFormat.Base64UrlStrict` enforces, so two decoders must be kept in step, and every direct call to the .NET
  codecs leaves a reviewer to check by hand that it cannot decode leniently, sizes its buffer right and zeroes what it
  should.
- **Only NCode.Buffers' `BinaryTextEncoding` (chosen).** It validates, sizes, encodes and decodes char and UTF-8 text
  into spans, writers and rentals in every format, so one API holds the strict rules and the ban leaves no other path.
- **Every buffer from `BufferFactory`, sensitivity stated at the call, lenient encodings banned in every project
  (chosen).** The analyzer enforces the encoding rule, and the one rental API makes sensitivity visible.

## Consequences

- Sensitive buffers are zeroed on return, and the rental call shows at review whether a buffer is sensitive.
- The compact `b64=false` JWS signs and verifies the payload's real bytes, and a DPoP proof whose access token is not
  ASCII fails its `ath` check (`Ascii.IsValid` in `DefaultDPoPProofService`).
- A base64url value with padding, whitespace, a one-character remainder or non-zero trailing bits is refused wherever
  the product reads one.
- A lenient encoding, a .NET Base64, base64url or hexadecimal member in any project, or a bare buffer source or
  `RandomNumberGenerator.GetBytes(int)` outside a test project fails the build with `RS0030`.
- At NCodeGroup/identity `v0.7.4` (read 2026-12-05) three types hold key material outside a `Secret<T>`, and each
  breaks decision 9 until it holds the material in one:
  - `DefaultSecretKeyMaterialProtector` holds its per-process key in the private auto-properties `KeyLease` and `Key`,
    the lease `BufferFactory.RentRandom` returns and the memory over it, pinned and zeroed on dispose
    ([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
  - `GeneratedSecretKeyMaterial.SecretMaterial` holds a generated symmetric key, shown once, as the base64url `string`
    that `SymmetricSecretKeyTypeDescriptor.GenerateKeyMaterial` encodes with `BinaryTextEncoding.EncodeToString`, which
    decision 10 keeps for a public value.
  - `JsonWebKey` holds every member of a key, a private key's `d`, `k` or `priv` included, in a `JsonElement`.
- Smell: a bare buffer source outside a test project, a `Rent` followed by a fill with random bytes, encoded text or
  decoded binary text, a lenient encoding, a base64url decoder other than `BinaryTextEncoding`, or a secret held in a
  field or an auto-property outside a `Secret<T>`.

## References

- [NCodeGroup/identity ADR-1266](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1266-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)
  — decision 12 and the buffer and encoding rules, split from it
- [project-template ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) —
  spans, pooled buffers and cleared secrets
- [project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
  — secrets in pinned, pooled buffers
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — the per-process key
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the banned-API lists and the allowed packages
- [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) — the benchmarks
- [NCodeGroup/Buffers ADR-1031](https://github.com/NCodeGroup/Buffers/blob/v5.7.1/docs/decisions/1031-a-strict-base64url-format-decodes-only-the-canonical-unpadded-text-jose-requires.md)
  — the strict base64url format
- [NCodeGroup/Buffers ADR-1035](https://github.com/NCodeGroup/Buffers/blob/v5.7.1/docs/decisions/1035-binary-text-helpers-cover-spans-utf-8-validation-sizing-and-public-strings-and-arrays.md)
  — the binary-text helpers
- `BannedSymbols.Encoding.txt`, `BannedSymbols.Buffers.txt`
- `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs` — the `ath` check
- [NCodeGroup/Secrets `src/NCode.Secrets/KeyMaterial/DefaultSecretKeyMaterialProtector.cs`](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/src/NCode.Secrets/KeyMaterial/DefaultSecretKeyMaterialProtector.cs)
  — the per-process key
- [NCodeGroup/Secrets `src/NCode.Secrets.Abstractions/KeyMaterial/GeneratedSecretKeyMaterial.cs`](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/src/NCode.Secrets.Abstractions/KeyMaterial/GeneratedSecretKeyMaterial.cs)
  — the generated symmetric key
- `src/NCode.Jwk/JsonWebKey.cs` — a JSON Web Key's members
- [#18](https://github.com/NCodeGroup/Jose/issues/18) (this decision)
