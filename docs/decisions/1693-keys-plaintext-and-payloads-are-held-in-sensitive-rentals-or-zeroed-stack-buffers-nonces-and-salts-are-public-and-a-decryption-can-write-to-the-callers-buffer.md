# 1693. Keys, plaintext and payloads are held in sensitive rentals or zeroed stack buffers, nonces and salts are public, and a decryption can write to the caller's buffer

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** NCode Group
- **Amends:** 1567

## Context

[ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)
decision 3 has every rental that holds a key, a password, a nonce, decrypted JWE plaintext or a payload serialized or
compressed before encryption take `isSensitive: true`, which pins it and zeroes it when it is returned, and
[project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
rule 3 lets a small buffer of constant size live on the stack instead. An audit of every place under `src/` that holds
a private or symmetric key, a password, a content encryption key, decrypted plaintext or a payload before it is
encrypted, made on 2026-12-15, shows decision 3 wrong in one place and the code short of it in six:

- A nonce, an initialization vector or a salt is public: its token carries it in the clear. None is a sensitive
  rental: the JWE initialization vector, the AES key wrap's `iv`, the PBES2 salt and the COSE nonce are spans on the
  stack, unpinned arrays or rentals with `isSensitive: false`.
- `CommonJoseEncoder` encodes a payload given as text to UTF-8 in a plain rental, while the same payload serialized
  from an object is a sensitive one.
- The JOSE serializer holds a JWS payload's encoded text and its signing input in plain rentals. A JWS payload is
  public in its token, unless the JWS is the plaintext of a Nested JWT, which the serializer can't tell.
- The JWT issuer holds a Nested JWT's signed token, the plaintext of the enclosing JWE, in a `string`.
- `OkpKeyEncoder` writes and reads an OKP key's PKCS#8 through `AsnWriter` and `AsnReader`, which keep what they write
  in an array of their own and return each octet string as a new one, so the private key passes through arrays the
  collector can move.
- The COSE serializer decrypts a message's plaintext into a new array, and its API gives a caller no other way to
  receive it, while the JOSE serializer also writes a JWE's plaintext to the caller's writer.
- The remote key prover encrypts and decrypts its challenge in plain rentals.

## Decision

**Every buffer the packages fill with a private or symmetric key, a password, a shared secret or a key derived from
one, decrypted plaintext or a payload before it is encrypted is a sensitive rental, or a span on the stack of a small,
fixed size that the code zeroes after use; a nonce, an initialization vector, a salt and every other value a token
carries in the clear is not one. What a call returns is its caller's, and each decryption has a form that writes the
plaintext to a buffer the caller owns.**

1. **Decision 3 names no nonce.** A nonce, an initialization vector, a salt, an authentication tag, ciphertext, an
   encrypted key, a header, a signature and a public key are public in the token that carries them, and are rented
   with `isSensitive: false`. This amends ADR-1567 decision 3, whose list of what is always sensitive names nonces.
2. **Decision 3 governs rentals, and the stack follows project-template ADR-0156 rule 3.** A secret of a small, fixed
   size, such as an EdDSA seed or an X25519 or X448 ephemeral private key, may live in a `stackalloc` span, which the
   code zeroes with `CryptographicOperations.ZeroMemory` in a `finally` once the operation ends.
3. **A payload is sensitive whether it is signed or encrypted.** The JOSE serializer can't tell a JWS that a Nested
   JWT encrypts from one that stays public, so every buffer that holds a payload, its encoded text or a JWS signing
   input while the serializer signs, verifies, encrypts or decrypts it is a sensitive rental; the headers and
   signatures beside it stay plain. The JWT issuer signs a Nested JWT's token into a sensitive buffer and encrypts it
   from there.
4. **No platform encoder that keeps an array of its own sees a private key.** An OKP key's PKCS#8 is written by hand
   into the caller's writer, with only the algorithm identifier through an `AsnWriter`, and read in place with
   `AsnDecoder`, so the key is a slice of the caller's buffer.
5. **A decryption can write to the caller's buffer.** `ICoseSerializer.Decrypt` has an overload that writes the
   plaintext to a writer the caller passes by reference, of any type that implements `IBufferWriter<byte>`, a ref struct
   included, in the generic shape of project-template ADR-0112 decision 1, and returns a `CoseDecryptedMessage`, which
   names what decrypted the message, as `IJoseSerializer.DecodeAsync` writes a JWE's plaintext to an
   `IBufferWriter<byte>`. Each key it tries decrypts into a sensitive rental, so a key that fails writes nothing. The
   members that return the plaintext, as a `string`, an object or a `CoseVerifiedMessage`'s `Content`, decrypt into a
   sensitive rental and copy it into their result.
6. **What a call returns is its caller's.** A token the packages write or read as a `string`, a payload decoded as a
   `string` or an object, a validated JWT's claims and enclosed JWS, and a CWT's claims and decrypted message are in
   the types the calls return, which the rule doesn't reach.

## Options considered

- **(a) Nonces rented as sensitive, as decision 3 states.** Rejected: a nonce is public in its token, so pinning and
  zeroing it protects nothing.
- **(b) A JWS payload treated as public.** Rejected: a Nested JWT's JWS is the plaintext of its JWE, and the serializer
  that signs or verifies it can't tell.
- **(c) A flag that tells the serializer that a JWS will be encrypted.** Rejected: it is a parameter that selects
  behavior, which the C# conventions rule out, and a caller that forgets it holds plaintext in plain rentals.
- **(d) A disposable COSE result that owns its plaintext.** Rejected: it hands the caller a view of a pooled buffer
  that another rental can reuse once the result is disposed, and the CWT validator, which puts the decrypted message in
  its own result, could neither dispose it nor leave that to its callers; no other type of the product is disposable.
- **(e) A writer overload beside each member that returns plaintext, and sensitive buffers for every payload
  (chosen).** It matches the JOSE serializer, leaves every existing call as it is, and the caller chooses the buffer.

## Consequences

- A JWS that is signed or verified rents its signing input from the pinned pool, which zeroes it when it is returned;
  one larger than `SecureMemoryPool<byte>.PageSize`, 4096 bytes, is a fresh pinned allocation
  ([ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md)).
- Where the code can't keep the rule, it stays as it is:
  - A native key handle, such as an `RSA`, `ECDsa`, `ECDiffieHellman`, `AesGcm` or `Aes` instance, and an HMAC or
    PBKDF2 call copy their key into memory the platform owns
    ([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
  - `ECDiffieHellman.DeriveRawSecretAgreement` returns the shared secret only as an array, which
    `EccEcdhKeyAgreement` zeroes as soon as it has copied it.
  - An encrypted CWT's claims set and its `COSE_Sign1` or `COSE_Mac0` message are plain arrays that nothing zeroes: the
    writer of `System.Formats.Cbor` keeps what it writes in an array of its own, and the COSE serializer returns each
    encoded message as an array
    ([ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)).
  - The field and scalar arithmetic of `NCode.Jose.EdDsa` leaves intermediate values on the stack unzeroed, as
    ADR-1567 decision 5 lets a hot-path primitive.
  - A validated JWT's claims are a `JsonElement`, a CWT's are `CoseValue`s, and a Nested JWT's enclosed JWS is a
    `string`, and none of them can be zeroed.
- Smell: a nonce, an initialization vector or a salt in a sensitive rental; a key, a password, plaintext or a payload
  in a plain rental, an array, a `string` or an `AsnWriter`; a member that returns plaintext with no overload that
  writes it to the caller's buffer.

## References

- `src/NCode.Jose/Encoders/CommonJoseEncoder.cs`, `src/NCode.Jose/JoseSerializer.Jws.Encode.cs`,
  `src/NCode.Jose/JoseSerializer.Jws.Verify.cs`, `src/NCode.Jwt/Issuance/DefaultJwtIssuer.cs`,
  `src/NCode.Jose.EdDsa/KeyTypes/OkpKeyEncoder.cs`, `src/NCode.Cose/DefaultCoseSerializer.Encrypt.cs`
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — binary data uses BufferFactory rentals with explicit sensitivity
- [project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
  — secrets in pinned, pooled buffers, and small ones on the stack
- [project-template ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md)
  — binary data in spans and caller-owned writers, and the generic shape a struct writer needs
- [ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family over System.Formats.Cbor and the family's keys and algorithms
  — the COSE package family over `System.Formats.Cbor`
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — the per-process key
- RFC 7519 §5.2 (the Nested JWT), RFC 8410 §7 (an OKP key's PKCS#8), RFC 5958 §2 (`OneAsymmetricKey`)
- [#197](https://github.com/NCodeGroup/Jose/issues/197) — the security considerations guide, whose statements led to
  this decision
