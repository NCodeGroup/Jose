# 1697. A Nested JWT's enclosed header is checked after its JWE is decrypted, and a discovery fetch is tagged with its document

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** NCode Group
- **Amends:** 1154, 1637

## Context

Two accepted records say more than the code does, and a page that takes a fact from a record's headline repeats the
difference.

[ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)
decision 4, and the sentence that opens its Decision, have the validator check every header, the enclosing JWE's and
the enclosed JWS's, before a key is selected or a byte is decrypted. The enclosed JWS lies in the JWE's ciphertext, so
its header can't be read until the JWE is decrypted. In
[`DefaultJwtValidator`](../../src/NCode.Jwt/Validation/DefaultJwtValidator.cs), `DecodeNestedAsync` checks the JWE's
`alg`, `enc`, `zip` when it has one, and `cty`, selects a decryption key and decrypts; `DecodeSignedAsync` then checks
the enclosed JWS's `alg` against the caller's list before it resolves a validation key or verifies the signature.

[ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
names an algorithm in its title, says that each operation's histogram and span are tagged with it, and says that a
discovery fetch "does the same". A fetch has no algorithm:
[`DiscoveryFetchMeasurement`](../../src/NCode.Jose.Discovery/Telemetry/DiscoveryFetchMeasurement.cs) tags the histogram
and the span with `ncode.jose.discovery.document` and `ncode.jose.outcome`, and with `error.type` for a failure, as the
fetch's row in decision 1 of that record lists.

## Decision

**Each header of a JWT is checked before the first cryptographic operation that uses its algorithm, so the enclosed
JWS's header of a Nested JWT is checked once its JWE is decrypted, and a discovery fetch's histogram and span carry its
document and outcome, never an algorithm.**

1. **The JWE's header.** Its `alg`, `enc`, `zip` when it has one, and `cty` are checked against the caller's lists and
   the `cty` rule before a decryption key is selected or a byte is decrypted.
2. **The enclosed JWS's header.** Its `alg` is checked after the JWE is decrypted, the first moment the header can be
   read, and before a validation key is resolved or the signature is verified. RFC 8725 §3.1 has a library perform no
   cryptographic operation with an algorithm outside the caller's set, and the verification is the operation the
   enclosed `alg` names.
3. **A fetch's tags.** `ncode.jose.discovery.fetch.duration` and the span of a fetch carry
   `ncode.jose.discovery.document` (`key_set`, `provider_metadata` or `status_list`, the last named by
   [ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md)
   decision 8) and `ncode.jose.outcome`, and `error.type` for an outcome other than `success`; they carry no
   `ncode.jose.algorithm`. Every other histogram of ADR-1637 decision 1 carries the algorithm attribute its row
   lists.
4. **Amends.** ADR-1154 decision 4 and the sentence that opens its Decision, for the enclosed JWS's header, and
   ADR-1637's title and the sentence of its Decision that says a fetch "does the same", for a fetch's tags. Each
   record's text stays as it is apart from its status line.

## Options considered

- **(a) Edit the sentences in the two records.** Rejected: both are accepted records, and an accepted record's decision
  is never rewritten ([README](README.md)).
- **(b) Read the enclosed header before the decryption.** Rejected: the header lies in the ciphertext, so no check of it
  can come first.
- **(c) Tag a fetch with an algorithm.** Rejected: a fetch signs and verifies nothing, so the tag would hold no value,
  and the document kind is what tells the fetches of a key set, provider metadata and a status list token apart.
- **(d) One record that amends both (chosen).** Both are one fault, a sentence looser than the code, and a second
  record would repeat the context.

## Consequences

- A page that states how a Nested JWT's headers are checked, or how a fetch is tagged, links this record beside the
  one it amends.
- The code and [metrics.md](../metrics.md) already say what this record says, so nothing but the two records' status
  lines and the index changes.
- Smell: a page, comment or test that has the enclosed JWS's header checked before the JWE is decrypted, or tags a fetch
  with `ncode.jose.algorithm`.

## References

- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — the validator's header checks
- [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md):
  Each token and cryptographic operation records one duration histogram and one span, tagged with its algorithm and
  outcome
  — the histograms and spans
- [ADR-1676](1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md):
  NCode.Jose.Discovery ships an HTTP status list token resolver that follows a bounded number of redirects and caches
  each token within its ttl and exp
  — the `status_list` document
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) §3.1 (algorithm verification)
- [src/NCode.Jwt/Validation/DefaultJwtValidator.cs](../../src/NCode.Jwt/Validation/DefaultJwtValidator.cs) and
  [src/NCode.Jose.Discovery/Telemetry/DiscoveryFetchMeasurement.cs](../../src/NCode.Jose.Discovery/Telemetry/DiscoveryFetchMeasurement.cs)
- [#360](https://github.com/NCodeGroup/Jose/issues/360) (the lesson that a page takes each fact from the code, which
  names these two records as ones that could be amended)
