# 1572. A generated symmetric key is revealed once as base64url text in a Secret that its caller disposes

- **Status:** Moved to [NCodeGroup/Secrets ADR-1572](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md)
- **Date:** 2026-12-05
- **Deciders:** NCode Group
- **Amends:** 1567

## Context

A symmetric key that the key model generates is revealed once, to the caller that asked for it, and never again
([NCodeGroup/identity ADR-1050](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1050-a-secret-is-generated-by-the-server-revealed-once-and-never-cached.md)).
`ISecretKeyTypeDescriptor.GenerateKeyMaterial` writes the raw key to its caller's sensitive writer and returns a
`GeneratedSecretKeyMaterial` that describes it; for a symmetric key, its `SecretMaterial` carries the reveal, the key
as base64url text.

[ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)
decision 9 holds a secret kept in a field or an auto-property in NCode.Buffers' `Secret<T>`, which holds it in a
pinned buffer, prints `[REDACTED]` from `ToString` and the debugger, and zeroes it on dispose
([NCodeGroup/Buffers ADR-1029](https://github.com/NCodeGroup/Buffers/blob/v5.7.0/docs/decisions/1029-secret-t-holds-a-secret-it-never-prints.md)),
and its decision 10 keeps `string` results for public values.
[Project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
rule 6 keeps secret text out of a `string`, which cannot be zeroed. A generated key's reveal is secret text, not a
public value, and `DefaultSecretKeyMaterialProtector` keeps its per-process key
([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md))
in an auto-property for its lifetime. ADR-1567's Consequences name both `GeneratedSecretKeyMaterial` and
`DefaultSecretKeyMaterialProtector` as holding key material outside a `Secret<T>`, and this record amends them.

## Decision

**A generated symmetric key's one-time reveal is its base64url text in a `Secret<char>` that the returned
`GeneratedSecretKeyMaterial` owns, and its caller disposes; the key model's other secrets in fields are `Secret<T>`
too.**

1. **The reveal.** `GeneratedSecretKeyMaterial.SecretMaterial` is a `Secret<char>?`: the key's text in
   `BinaryTextFormat.Base64UrlStrict`, or `null` for a key with nothing to reveal, which is every asymmetric key. The
   descriptor encodes the text with `BinaryTextEncoding.RentEncoded` into a sensitive rental and copies it into the
   secret with `Secret.Create`, the field form project-template ADR-0156 rule 8 names, and the rental is zeroed when it
   is disposed.
2. **Ownership.** `GeneratedSecretKeyMaterial` is `IDisposable`, and disposing it disposes its `SecretMaterial`. The
   caller that generates a key disposes the material once it has revealed the text, and writes the text from
   `SecretMaterial.Reveal()` to its response without making a `string` of it.
3. **The protector's key.** `DefaultSecretKeyMaterialProtector` holds its per-process key in a `Secret<byte>`, copied
   by `Secret.Create` from the rental `BufferFactory.RentRandom` fills, and disposes it when it is disposed, so
   ADR-1540's pinned key, zeroed on dispose, never prints.
4. **ADR-1567 amended.** Of the types ADR-1567's Consequences name as holding key material outside a `Secret<T>`, only
   `JsonWebKey` remains: `DefaultSecretKeyMaterialProtector` and `GeneratedSecretKeyMaterial` hold theirs in a
   `Secret<T>` and keep decision 9.

## Options considered

- **The reveal as a `string`.** Rejected: a `string` cannot be zeroed and prints wherever it is logged or inspected,
  which project-template ADR-0156 rule 6 and ADR-1567 decision 9 forbid.
- **The raw key in a `Secret<byte>`.** Rejected: it repeats the bytes the descriptor already wrote to its caller's
  writer, and every caller that reveals the key would encode it into a buffer of its own; the reveal is the text the
  caller shows.
- **The text written to a second writer the caller passes.** Rejected: it changes `GenerateKeyMaterial`'s signature
  for every key type, while only a symmetric key reveals anything.
- **A `Secret<T>` filled in place by `Secret.Create`'s action.** Rejected: it fills a secret with random bytes or
  encoded text outside the rental helpers ADR-1567 decision 9 names; the transient rental the helper returns is
  pinned and zeroed too.
- **The base64url text in a `Secret<char>` the returned material owns (chosen).** The reveal stays the text callers
  show, it never prints and is zeroed on dispose, and the descriptor seam keeps its shape.

## Consequences

- A caller of `GenerateKeyMaterial` disposes the `GeneratedSecretKeyMaterial` it receives; one that never disposes it
  leaves the revealed text in a pinned buffer that is never zeroed.
- The revealed text prints `[REDACTED]` from `ToString` and the debugger, and is read only through
  `SecretMaterial.Reveal()`, `CopyTo` or `FixedTimeEquals`.
- The protector's key prints `[REDACTED]` from the debugger, and `Reveal()` reads it for each `AesGcm` it creates.
- `JsonWebKey` is the one type ADR-1567's Consequences still name.
- Smell: a `string` made from `SecretMaterial.Reveal()` outside a test, or a `GeneratedSecretKeyMaterial` that is not
  disposed.

## References

- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — decision 9, `Secret<T>` for a secret in a field, amended here
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — the per-process key
- [project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
  — secret text never in a `string`, and `Secret.Create` for a field
- [NCodeGroup/identity ADR-1050](https://github.com/NCodeGroup/identity/blob/v0.8.0/docs/decisions/1050-a-secret-is-generated-by-the-server-revealed-once-and-never-cached.md)
  — a secret is revealed once
- [NCodeGroup/Buffers ADR-1029](https://github.com/NCodeGroup/Buffers/blob/v5.7.0/docs/decisions/1029-secret-t-holds-a-secret-it-never-prints.md)
  — `Secret<T>`
- `src/NCode.Jose.Secrets.Abstractions/KeyMaterial/GeneratedSecretKeyMaterial.cs` — the reveal
- `src/NCode.Jose.Secrets/KeyTypes/SymmetricSecretKeyTypeDescriptor.cs` — the encoding
- `src/NCode.Jose.Secrets/KeyMaterial/DefaultSecretKeyMaterialProtector.cs` — the per-process key
- [#31](https://github.com/NCodeGroup/Jose/issues/31) and [#33](https://github.com/NCodeGroup/Jose/issues/33) (this
  decision)
