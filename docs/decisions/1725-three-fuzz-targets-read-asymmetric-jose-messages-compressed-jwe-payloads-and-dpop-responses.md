# 1725. Three fuzz targets read asymmetric JOSE messages, compressed JWE payloads and DPoP responses

- **Status:** Accepted (amended by 1726)
- **Date:** 2026-12-27
- **Deciders:** NCode Group
- **Amends:** 1724

## Context

[ADR-1692](1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)
fuzzes the parsers of untrusted input through one target per parser group, and
[ADR-1724](1724-property-tests-with-fscheck-check-the-invariants-and-a-fuzz-target-reads-token-status-lists.md)
adds the `status-list` target. Three paths that read untrusted input are reached by no target.

- The `jose` target decodes with the harness's symmetric key alone, so the verification of `ES256` and `EdDSA`
  signatures and the `ECDH-ES` key agreement with the `epk` of a header never read a fuzzed input.
- A mutated JWE fails its authentication tag before its payload is inflated, so the `DEF` decompression and its size
  limit never read a fuzzed input.
- A DPoP client reads the `WWW-Authenticate` and `DPoP-Nonce` headers of a `401` and the JSON error body of a `400`
  through `NCode.Jose.DPoP.Http`, which the harness doesn't reference.

ADR-1692's consequences ask a new parser of untrusted input for a target, its seeds and its row in the workflow's
matrix.

## Decision

**The harness gains the `jose-asym`, `jwe-zip` and `dpop-http` targets, with Ed25519 and X25519 keys derived from
fixed labels, and `build/Invoke-Fuzz.ps1` instruments the assemblies they read.**

1. **`jose-asym`.** Parses its input as a JWS or JWE and decodes it with the harness's P-256, Ed25519 and X25519
   keys. Its seeds, in each serialization, are an `ES256` JWS, an `EdDSA` JWS, an `ECDH-ES` JWE with `A256GCM` to
   the P-256 key and an `ECDH-ES+A128KW` JWE to the X25519 key.
2. **`jwe-zip`.** Encrypts its input with `dir` and `A256GCM`, under a protected header that names `"zip":"DEF"`,
   with the harness's symmetric key and a fixed nonce, and decodes the compact JWE, so the inflation and its size
   limit read the input. Its seeds are the `DEF` compression of a JSON payload, of 4096 zero bytes and of an empty
   payload.
3. **`dpop-http`.** Reads its input's first line, when it holds no control character but a tab, as the value of the
   `WWW-Authenticate` and `DPoP-Nonce` headers of a `401`, through `UseNonceChallenge.IsInChallenge` and
   `DPoPNonceHeader.TryRead`, and the rest as the `application/json` body of a `400`, through
   `UseNonceChallenge.IsInBodyAsync`.
4. **The harness.** `tests/NCode.Jose.Fuzz` references `NCode.Jose.DPoP.Http`, `NCode.Jose.EdDsa` and
   `NCode.Jose.Secp256k1` and registers `AddEdDsa()` and `AddSecp256k1()`. Its Ed25519 and X25519 keys are read
   from an RFC 8410 PKCS#8 whose seed is the SHA-256 of a fixed label, as its P-256 key is derived from one, so the
   seeds verify in the next process (ADR-1692 decision 4). The `jwk` seeds add those two keys' public JWKs and a
   fixed secp256k1 public JWK, written as text.
5. **The instrumented assemblies.** `build/Invoke-Fuzz.ps1` instruments `NCode.Jose.DPoP.Http.dll`,
   `NCode.Jose.EdDsa.dll` and `NCode.Jose.Secp256k1.dll` beside the assemblies of ADR-1692 and ADR-1724 decision
   2, and the matrix of `.github/workflows/fuzz.yml` runs each new target.
6. **A finding.** ADR-1692 decision 3 holds: `jose-asym` and `jwe-zip` ignore a `JoseException`, and `dpop-http`
   ignores nothing, since each of its reads returns a verdict. A finding takes the path of ADR-1692 decision 6.

This record extends the targets and the instrumented assemblies of ADR-1724 decision 2. ADR-1692's decisions hold
as they are: a target for each new parser is what its consequences ask for.

## Options considered

- **Decode the `jose` target's input with every key.** Rejected: an asymmetric verification costs more than an
  HMAC, so every `jose` input would run slower, and a target of its own keeps each corpus apart.
- **Fuzz a mutated JWE for the decompression.** Rejected: its authentication tag fails first, so the inflation is
  never reached.
- **Keys generated at random in each run.** Rejected: a seed would not verify in the next process, which ADR-1692
  decision 4 asks of the seeds.
- **Three targets, with keys derived from fixed labels (chosen).**

## Consequences

- The daily fuzz run takes three more jobs.
- libFuzzer's coverage feedback reaches the EdDSA, secp256k1 and DPoP HTTP code.
- Smell: a seed signed or encrypted with a key generated at random, or a target that reads an assembly the script
  doesn't instrument.

## References

- [tests/NCode.Jose.Fuzz](../../tests/NCode.Jose.Fuzz/README.md), [build/Invoke-Fuzz.ps1](../../build/Invoke-Fuzz.ps1)
  and [fuzz.yml](../../.github/workflows/fuzz.yml)
- [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410): Ed25519 and X25519 keys and their PKCS#8
- [#562](https://github.com/NCodeGroup/Jose/issues/562) (this decision)
