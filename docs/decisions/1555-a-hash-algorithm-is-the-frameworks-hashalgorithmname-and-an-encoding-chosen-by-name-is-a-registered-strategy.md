# 1555. A hash algorithm is the framework's HashAlgorithmName, and an encoding chosen by name is a registered strategy

- **Status:** Accepted (amended by 1571)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

The product hashes for its signature algorithms, JSON Web Key thumbprints (RFC 7638), SD-JWT disclosure digests and
remote signing digests. The set of hash algorithms is not closed under the test of
[ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md): an algorithm ending in `384` needs SHA-384, and the
framework hashes the SHA-3 family where the platform supports it.
[NCodeGroup/identity ADR-1190](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1190-hashing-names-the-framework-algorithm-and-binary-encodings-are-registered-strategies.md)
makes the framework's `HashAlgorithmName` the vocabulary of hash algorithms, and a binary encoding named by a string a
registered strategy.

At NCodeGroup/identity `v0.7.4` the product takes a `HashAlgorithmName` in `JsonWebKey.ComputeThumbprint`,
`SignatureAlgorithm.HashAlgorithmName`, `EccSignatureAlgorithmSpecification.HashAlgorithmName`,
`SdJwtDigestAlgorithm.HashAlgorithmName` and `RemoteSigningAlgorithm.DigestAlgorithm`, and `HashAlgorithmNameExtensions`
in `NCode.Jose.Abstractions` computes digests and their sizes through the framework (read 2026-12-05).

## Decision

**A hash algorithm in the product is the framework's `System.Security.Cryptography.HashAlgorithmName`, and the
framework computes the digest; a binary encoding the product's API takes by name is a registered strategy.**

1. **The name.** Every API of the product that takes or exposes a hash algorithm uses `HashAlgorithmName`, the open
   vocabulary RSA, ECDsa and PBKDF2 use. The product keeps no enum or registry of hash algorithms.
2. **The digest.** `HashAlgorithmNameExtensions` computes a digest with `CryptographicOperations.TryHashData` and its
   size with `IncrementalHash`, so every algorithm the platform implements works without a library change, and the
   size comes from the framework, never from an ordinal.
3. **Refused names.** `HashAlgorithmNameExtensions` refuses an empty name, `MD5`, whose collision resistance is broken
   (RFC 6151), and a name the platform does not implement, with an `ArgumentException` that names the algorithm, so
   every algorithm that resolves its hash through it, such as the signature and SD-JWT digest algorithms, refuses them
   too. `JsonWebKey.ComputeThumbprint`, in the foundation package `NCode.Jwk`, which `NCode.Jose.Abstractions` depends
   on, hashes with `IncrementalHash` directly, so a name the platform does not implement fails there with the
   framework's `CryptographicException`.
4. **Encodings.** The product's wire encodings, such as base64url (RFC 7515 section 2), are fixed by the specifications
   it implements and form no vocabulary. A binary-to-text encoding the product's API takes by name is an open
   vocabulary under ADR-1554: each name is the `Name` of a registered strategy, resolved through a catalog that throws
   `InvalidOperationException` on a name registered twice and rejects an unregistered name with an `ArgumentException`
   that names it, so a package adds an encoding by registering one.

## Options considered

- **An enum of hash algorithms or encodings.** Rejected: each added member is a library change, the failure ADR-1554
  describes, and an enum whose values are digest lengths encodes the length in its ordinal.
- **A hash-algorithm registry of the product's own.** Rejected: the framework already defines the vocabulary and the
  implementation, and a second registry can drift from what the platform supports.
- **An encoder instance instead of a name.** Rejected: a setting or a stored value carries a name, and resolving it
  through the registered collection keeps one place that validates the set.
- **The framework's `HashAlgorithmName` and registered encoding strategies (chosen).**

## Consequences

- SHA-384 and, where the platform supports it, the SHA-3 family are available to every caller and every contributed
  algorithm.
- A test double matches a hash algorithm by `HashAlgorithmName` value equality.
- Smell: a `switch` over hash algorithm names, or a digest size written as a constant beside its algorithm.

## References

- [NCodeGroup/identity ADR-1190](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1190-hashing-names-the-framework-algorithm-and-binary-encodings-are-registered-strategies.md)
  — the rule this record takes
- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) — open vocabularies
- [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) — the Base64, Base64url and Base16 encodings
- [RFC 6151](https://www.rfc-editor.org/rfc/rfc6151) — MD5's security considerations
- [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) — JSON Web Key thumbprints
- [#13](https://github.com/NCodeGroup/Jose/issues/13) (this decision)
