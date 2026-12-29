# 1744. An InvalidOperationException from a COSE recipient's key unwrap propagates

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1733

## Context

[ADR-1733](1733-cose-and-cwt-decrypt-asynchronously-so-a-recipient-key-in-a-key-management-service-unwraps-the-content-key.md)
decision 2 counts an `InvalidOperationException` among the failures that mean a candidate key doesn't yield a
recipient's content key, on the ground that a local algorithm throws it for a malformed wrapped key, such as AES key
wrap for a ciphertext that is too short. No local algorithm does: `DefaultAesKeyWrap` throws a `JoseException` for a
wrapped key shorter than 128 bits or not a multiple of 64 bits, and a `JoseEncryptionException` when its integrity
check fails; a key distribution algorithm refuses a remote key on the synchronous path with a
`JoseInvalidAlgorithmException`. Catching `InvalidOperationException` only hid the failure of a key management
service, or of an algorithm in a bad state, as `decryption_failed` or `invalid_signature`.

## Decision

**A `JoseException`, `CryptographicException` or `ArgumentException` from unwrapping a recipient's content key or
MAC key means that the candidate key doesn't yield it; an `InvalidOperationException`, like a transport failure of
the service, propagates.**

1. **Both paths.** The rule holds for the synchronous unwrap of `Decrypt` and `Verify` and for the asynchronous one
   of `DecryptAsync` and `VerifyAsync`, for each recipient whose key distribution algorithm unwraps a key.
2. **Amends ADR-1733 decision 2,** whose list of failures names `InvalidOperationException`. Cancellation and every
   other exception propagate, as there.
3. **Direct ECDH stays.** A direct ECDH recipient agrees its key through `IEcdhKeyAgreement` and catches that
   agreement's failures itself; this decision leaves it as it is.

## Options considered

- **Narrow the catch (chosen).** The library's algorithms throw none of what it drops, and a test pins the
  `JoseException` of `DefaultAesKeyWrap`.
- **Make `DefaultAesKeyWrap` throw `InvalidOperationException`.** Rejected: it would change the JOSE package's
  exceptions to fit a COSE catch that has no other reason.
- **No change.** A key service in a bad state would keep failing a message as if its key were wrong.

## Consequences

- An `InvalidOperationException` from a recipient key's service fails the call instead of moving on to the next
  candidate key.
- Smell: an unwrap failure of a local algorithm that reaches the caller as an `InvalidOperationException`.

## References

- `src/NCode.Cose/Messages/CoseContentKeys.cs`, `src/NCode.Jose/Algorithms/KeyManagement/DefaultAesKeyWrap.cs`
- [#636](https://github.com/NCodeGroup/Jose/issues/636) (this decision)
