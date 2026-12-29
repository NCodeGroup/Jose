# 1565. Signing and content-key unwrapping are asynchronous from the JOSE algorithm to every caller

- **Status:** Accepted (amended by 1733, 1739)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

A key whose private half a key management service holds, an `IRemoteSecretKey`
([ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md)), signs,
decrypts and agrees keys through a network call that can wait, fail and be cancelled. A primitive that fills a caller's
span and returns cannot make that call without blocking its thread on a task, which the build bans
([project-template ADR-0102](project-template/0102-disallowed-apis-are-banned-at-build-time.md)).

The encode path is span-based. `JoseSerializer` builds a JWS signing input from the encoded header and payload, and a
span cannot be held across an `await`. The JWT encoder, DPoP proofs and SD-JWT issuance and presentation reach the
signature algorithm through that path, and COSE signing, which CWT issuance goes through, and the remote-key prover call
`SignAsync` themselves, so a signature that is asynchronous at the bottom is asynchronous at every caller. The decode
path is the mirror: a JWE decode reaches the key management algorithm, and a remote decryption key makes the unwrap
asynchronous at every decoder above it.

This record holds decisions 1, 2 and 4 to 8 of
[NCodeGroup/identity ADR-1472](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1472-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md),
and its decision 3 for the product's callers, read at `v0.7.4` on 2026-12-05.

## Decision

**Signing and content-key unwrapping are asynchronous from the JOSE algorithm to every caller, and only `TrySign`, the
algorithm's primitive for local material, signs synchronously.**

1. **The signature seam is `SignatureAlgorithm.SignAsync`.** It takes the secret key, the signing input as
   `ReadOnlyMemory<byte>`, the destination as `Memory<byte>` and a `CancellationToken`, and returns a `ValueTask<int>`
   of the bytes written. For an `IRemoteSecretKey` it checks the key's compatibility with the algorithm (throwing
   `JoseInvalidAlgorithmException`), awaits the key's `SignAsync`, and throws a `JoseException` unless the signature's
   length equals `GetSignatureSizeBytes` and `Verify` accepts it with the key's public half. For a local key it returns
   the count from `TrySign` as a completed `ValueTask`, with no state machine. `TrySign` stays the synchronous primitive
   for local material: a contributed algorithm implements `TrySign` and inherits `SignAsync`, which signs with a remote
   key through the key's own `SignAsync`.
2. **`JoseEncoder` encodes only asynchronously.** Its members are `EncodeAsync` over a payload as
   `ReadOnlyMemory<byte>`, a `string`, a `ReadOnlyMemory<char>` or a `T`, each returning a `ValueTask<string>` or, with
   an `IBufferWriter<char>` first, writing to it. `JoseSerializer` builds each JWS signing input into a pooled buffer
   held across the `await` (the `b64: false` form included), so no span crosses it. The JSON serializations compute
   every signature first, then write the JSON. A JWE encode completes synchronously behind its `ValueTask`.
3. **Every caller awaits with a `CancellationToken`.** `IJwtEncoder.EncodeAsync`, `IDPoPProofService.CreateProofAsync`,
   `ISdJwtIssuer.IssueAsync`, `ISdJwtHolder.CreatePresentationAsync`, `ICoseSerializer.EncodeSign1Async` and
   `EncodeSignAsync`, `ICwtIssuer.IssueAsync` and `IRemoteKeyProver.ProveAsync` each return a `ValueTask` and take a
   `CancellationToken` last.
4. **The unwrap seam is `KeyManagementAlgorithm.UnwrapKeyAsync`.** It takes the secret key, the header as a
   `JsonElement`, the encrypted content key as `ReadOnlyMemory<byte>`, the content key's destination as `Memory<byte>`
   and a `CancellationToken`, and returns a `ValueTask<int>`. The default refuses a remote key and otherwise wraps
   `TryUnwrapKey`; RSA-OAEP, `ECDH-ES` and `ECDH-ES+A*KW` refuse a remote key in `TryUnwrapKey` too. RSA-OAEP delegates
   to the remote key's `DecryptAsync`. `ECDH-ES` delegates only the agreement, `DeriveSharedSecretAsync` with the `epk`
   as a SubjectPublicKeyInfo, and runs the Concat KDF locally; `ECDH-ES+A*KW` also unwraps with AES locally.
5. **Decoding is asynchronous.** `IJoseSerializer.DecodeAsync` and `DeserializeAsync` are the decode members. A JWS
   decode completes synchronously behind its `ValueTask`, and `VerifyJws` stays synchronous. Every binary segment of a
   JWE is decoded before the unwrap, so a malformed token never reaches a service, and RSA-OAEP refuses an encrypted key
   that is not the size of the key's modulus before any call.
6. **A failed unwrap substitutes a random content key; a failed transport does not.** A `CryptographicException`,
   `JoseException` or `ArgumentException` from an unwrap substitutes a random content key
   ([ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)).
   Any other exception, such as a transport failure, an `IOException` or a cancellation, propagates, and in a
   JSON-serialized JWE it ends the decode instead of moving to the next recipient.
7. **The JWT validator decrypts asynchronously.** When the JWE header's `kid` matches an eligible decryption key, it
   tries only the keys it matches, so a well-addressed token costs at most one service call per key.
8. **COSE MAC and encryption stay synchronous.** A COSE recipient unwraps its content key through the synchronous
   `TryUnwrapKey`, which refuses a remote key, so COSE never sends a key to a service, and a COSE MAC is computed with a
   local key through `TrySign`.

## Options considered

- **Synchronous twins beside the asynchronous members.** Rejected: a synchronous `Encode` would sign with local keys and
  fail with remote ones, and each caller would choose between two paths that behave differently by key.
- **Blocking on the asynchronous call.** Rejected: a synchronous method over `SignAsync` blocks a thread per call on
  the network, risks deadlock under a synchronization context, and is banned (project-template ADR-0102).
- **Signing before encoding.** Rejected: the signing input is the encoder's own output, so the caller would duplicate
  the header and payload encoding.
- **A signing callback on the credentials.** Rejected: a delegate carried by the signing credentials moves the choice
  between local and remote signing into every credentials object and bypasses the algorithm's checks and its
  verification of the signature.
- **Verifying a remote decryption another way than the JWE tag.** Rejected: the JWE's authentication tag authenticates
  every remote result, so a second check adds a service call and no assurance.
- **Asynchronous signing and unwrapping from the algorithm to every caller (chosen).** One path serves local and remote
  keys.

## Consequences

- A remote signature honors the caller's cancellation.
- A local key pays no allocation for the asynchronous seam, because `SignAsync` returns a completed `ValueTask` from
  `TrySign`.
- Each signature holds one pooled copy of its signing input across the `await`, returned to the pool once the signature
  is written.
- A caller that only authenticates or encrypts with COSE does not await.
- A well-addressed encrypted JWT costs at most one service call per decryption key.
- Smell: a synchronous member other than `TrySign` that produces a signature, or a block on the task of `SignAsync` or
  `UnwrapKeyAsync`.

## References

- [NCodeGroup/identity ADR-1472](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1472-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md)
  — decisions 1, 2 and 4 to 8, and 3 for the product's callers, split from it
- [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md) — the
  remote key
- [ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md):
  The JOSE library implements neither none nor RSA1_5, and a failed JWE decryption reveals no cause
  — the random content key on a failed unwrap
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
  [ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md),
  [ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
  and [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md) —
  the decisions whose members are asynchronous
- [project-template ADR-0102](project-template/0102-disallowed-apis-are-banned-at-build-time.md) — no blocking on a
  task
- `src/NCode.Jose.Abstractions/Algorithms/SignatureAlgorithm.cs`,
  `src/NCode.Jose.Abstractions/Algorithms/KeyManagementAlgorithm.cs`, `src/NCode.Jose.Abstractions/IJoseEncoder.cs`
- `src/NCode.Jose/JoseSerializer.Jws.Encode.cs`, `src/NCode.Jose/JoseSerializer.Jwe.Decrypt.cs`,
  `src/NCode.Jose/JoseSerializer.Json.Decode.cs`
- `src/NCode.Jwt/Validation/DefaultJwtValidator.cs`, `src/NCode.Cose/Messages/CoseContentKeys.cs`
- RFC 7516 §11.5
- [#17](https://github.com/NCodeGroup/Jose/issues/17) (this decision)
