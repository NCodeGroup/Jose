# 1694. A JOSE JSON message carries at most a configured number of signatures and recipients, and one with more is refused before any key is used

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** NCode Group

## Context

A JWS in the general JSON serialization carries an array of signatures, and a JWE an array of recipients (RFC 7515
§7.2.1, RFC 7516 §7.2.1), and neither RFC bounds the array. The JOSE serializer decodes such a message by trying the
caller's key on each signature or recipient in turn until one verifies or decrypts, so the work one message demands
grows with the array its sender writes: each signature costs a verification, and each recipient that names a PBES2
algorithm the key fits costs a PBKDF2 derivation of up to 1 200 000 iterations, about half a second on the machine that
[ADR-1695](1695-a-pbes2-algorithm-writes-owasps-iteration-count-for-its-hash-by-default-and-refuses-a-count-below-1000-or-above-twice-it.md)
measured. An element of either array takes about a hundred bytes, so a message of a hundred kilobytes carries hundreds
of them, and the packages leave a message's size to their caller, who bounds the request that carries it.

The JWT validator reads only the compact serialization
([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)
decision 2), so these arrays reach a caller of `IJoseSerializer` itself. The COSE serializer bounds the same arrays:
`CoseOptions.MaxSignatures` and `MaxRecipients`, 16 each by default, refuse a `COSE_Sign`, `COSE_Mac` or `COSE_Encrypt`
message that carries more as it is read, and its encoder refuses to write one
([ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)).
`JoseSerializerOptions` holds the JOSE serializer's limits, such as `MaxDecompressedSizeBytes`, which a validator checks
when the host starts
([ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md)).

## Decision

**A JWS or JWE in the JSON serialization carries at most `JoseSerializerOptions.MaxSignatures` signatures or
`MaxRecipients` recipients, 16 each by default: the JOSE serializer refuses one with more with a `JoseException` when it
parses, verifies or decrypts it, before it reads any of their headers or uses any key, and refuses to write one.**

1. **The limits are options of the serializer.** `JoseSerializerOptions.MaxSignatures` and `MaxRecipients` default to
   16, as COSE's limits do. A host changes them with `Configure<JoseSerializerOptions>`, and the validator that
   `AddJoseLibrary()` registers refuses a value below 1 when the host starts, as it refuses a decompression limit below
   1, and names every limit it refuses in one failure.
2. **Every path that reads the arrays counts them first.** `IJoseSerializer.Parse`, which reads the headers of the first
   signature or recipient, and every decode, of a JWS with its payload or with a detached one and of a JWE, refuse a
   message whose `signatures` or `recipients` array holds more elements than its limit. A decode counts the array
   itself, so a `JsonJoseToken` that a caller builds without `Parse` is refused the same way. One check for each array
   serves every path.
3. **The serializer writes no message it refuses.** Encoding a JWS with more signatures, or a JWE with more recipients,
   than its limit throws a `JoseException` before anything is signed or encrypted.
4. **The compact and flattened serializations carry one signature or recipient**, which every limit admits.
5. **A message's size stays its caller's to bound.** Parsing a message takes time in proportion to its size, while its
   signatures and recipients multiply the work each key costs: the limits bound the multiplier.

## Options considered

- **(a) No limit.** Rejected: one message demands as many verifications or PBES2 derivations as its sender writes.
- **(b) A fixed limit that no host can change.** Rejected: the product's other limits on what a message can demand,
  COSE's and the decompression limit, are options a host sets, and a host that writes a message for more recipients
  raises the limit where it writes the message and where it reads it.
- **(c) A limit derived from the message's size.** Rejected: an element takes about a hundred bytes, so any size a
  request allows admits hundreds of them.
- **(d) A count of the keys tried, of only the signatures or recipients that a key fits.** Rejected: whether a message
  is refused would depend on the key, and the count would be known only while keys are used; the length of the array is
  the same for every key and is known before any is used.
- **(e) Options of the serializer, counted on every path before any key is used, and refused when writing.** Chosen.

## Consequences

- By default, one message demands at most 16 verifications, or 16 PBKDF2 derivations at ADR-1695's maximum count. A host
  that decrypts password-based JWEs from parties it doesn't trust lowers `MaxRecipients`, or names the PBES2 algorithms
  in `JoseSerializerOptions.DisabledAlgorithms`.
- A caller that reads a JSON message's header with `Parse` to choose a key is refused there, before it resolves one.
- A host that writes or reads messages with more than 16 signatures or recipients raises the limit where it writes them
  and where it reads them.
- Smell: a loop over the `signatures` or `recipients` of a JOSE message that doesn't count them against their limit
  first.

## References

- `src/NCode.Jose/JoseSerializer.Json.Decode.cs`, `src/NCode.Jose/JoseSerializer.Jws.Encode.cs`,
  `src/NCode.Jose/JoseSerializer.Jwe.cs`, `src/NCode.Jose.Abstractions/JoseSerializerOptions.cs`,
  `src/NCode.Jose/JoseSerializerOptionsValidator.cs`
- RFC 7515 §7.2.1 and RFC 7516 §7.2.1 (the general JSON serializations)
- [ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family over System.Formats.Cbor and the family's keys and algorithms
  — the COSE limits
- [ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md):
  A JWE payload decompresses only up to a configured limit, and a failed decompression is an error of its own
  — the JOSE serializer's decompression limit
- [ADR-1695](1695-a-pbes2-algorithm-writes-owasps-iteration-count-for-its-hash-by-default-and-refuses-a-count-below-1000-or-above-twice-it.md):
  A PBES2 algorithm writes OWASP's iteration count for its hash by default and refuses a count below 1000 or above twice
  it
  — the PBES2 iteration counts
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — the JWT validator reads only the compact serialization
- [#197](https://github.com/NCodeGroup/Jose/issues/197) — the security considerations guide, whose statements led to
  this decision
