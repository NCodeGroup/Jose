# 1739. A COSE MAC message verifies asynchronously, so a recipient key in a key management service unwraps its MAC key

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1565, 1637, 1733

## Context

ADR-1733 decision 3 keeps `ICoseSerializer.Verify` unwrapping a `COSE_Mac` recipient's MAC key with local keys only,
through the synchronous `TryUnwrapKey`, which refuses a remote key. A `COSE_Mac` addressed to a key whose private half
a key management service holds therefore reports `invalid_signature`, and a MACed CWT addressed to one can't be
validated. `DecryptAsync` already unwraps a `COSE_Encrypt` recipient's content key through the key distribution
algorithm's `UnwrapKeyAsync`, and a `COSE_Mac` recipient wraps its MAC key with the same algorithms.

## Decision

**`ICoseSerializer` gains `VerifyAsync`, which verifies as `Verify` does but unwraps a `COSE_Mac` recipient's MAC
key through `UnwrapKeyAsync`, so a recipient key held in a key management service unwraps it there, and the CWT
validator calls it.**

1. **A default implementation.** `VerifyAsync` by default checks its `CancellationToken` and calls `Verify`, so an
   implementation outside this repository still compiles and behaves as before. The library overrides it.
2. **One unwrap per candidate,** with the failure rules of ADR-1733 decision 2: a failure of the algorithm or of the
   key means that the key yields no MAC key, and cancellation and any other exception, such as a transport failure
   of the service, propagate. A MAC key the algorithm doesn't accept yields none either, as on the synchronous path.
3. **One way to read the message.** Both paths share reading a `COSE_Mac` message, choosing its recipients, selecting
   the candidate keys and describing the result or the failure; only the unwrap differs. A `COSE_Sign1`, `COSE_Sign`
   or `COSE_Mac0` has no recipient to unwrap, so `VerifyAsync` runs the synchronous code for it.
4. **`Verify` stays and unwraps with local keys only,** so a remote recipient key reports `invalid_signature` there.
   This replaces the last sentence of ADR-1733 decision 3, and COSE MAC joins the asynchronous unwrapping that
   ADR-1565 decision 8 kept it out of.
5. **The CWT validator.** `ICwtValidator.ValidateAsync` verifies through `VerifyAsync`.
6. **Telemetry.** `ncode.cose.verify.duration` covers `Verify` and `VerifyAsync`, amending ADR-1637 decision 1, and
   `VerifyAsync` starts its span inside an asynchronous method, as `DecryptAsync` does. The unwrapped MAC key is held
   in a sensitive rental, as ADR-1693 says.

## Options considered

- **Make `Verify` asynchronous in place.** Rejected: a breaking change for every caller and implementation.
- **Add the member without a default implementation.** Rejected: an outside implementation would stop compiling.
- **Block on `UnwrapKeyAsync` inside `Verify`.** Rejected: the build bans blocking on a task.
- **A default member that calls `Verify`, overridden by the library (chosen),** as with `DecryptAsync`.

## Consequences

- Good: a `COSE_Mac` addressed to a remote RSA-OAEP key verifies, and a MACed CWT addressed to one validates.
- Good: `Verify` keeps its behavior, and an outside implementation of `ICoseSerializer` keeps compiling.
- Bad: two ways to verify, and the synchronous one silently skips a remote key.
- Bad: each recipient key that the asynchronous path tries may cost a service call.
- Smell: a call to `Verify` in code that may hold a remote key, or a blocking wait on `VerifyAsync`.

## References

- [ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md):
  Signing and content-key unwrapping are asynchronous from the JOSE algorithm to every caller — amended here
- [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md):
  Each token and cryptographic operation records one duration histogram and one span, tagged with its algorithm and
  outcome — amended here
- [ADR-1733](1733-cose-and-cwt-decrypt-asynchronously-so-a-recipient-key-in-a-key-management-service-unwraps-the-content-key.md):
  COSE and CWT decrypt asynchronously, so a recipient key in a key management service unwraps the content key —
  amended here
- [#595](https://github.com/NCodeGroup/Jose/issues/595) (this decision)
