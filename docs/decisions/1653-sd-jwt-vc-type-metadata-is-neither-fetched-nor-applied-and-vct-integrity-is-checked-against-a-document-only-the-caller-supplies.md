# 1653. SD-JWT VC type metadata is neither fetched nor applied, and vct#integrity is checked against a document only the caller supplies

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

Draft 28 of SD-JWT VC
([ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md))
describes a credential's type, its `vct`, with Type Metadata (§5): a JSON document whose members are `vct`, `name`,
`description`, `extends`, `display` and `claims` (§5.2), with no schema member. A consumer may retrieve it from the
`vct` URL at its discretion, from a registry, by a method an ecosystem defines or from a cache (§5.3); a parent type
is reached through `extends` (§5.4), and display, rendering and claim metadata follow (§5.5, §5.6). Whether a holder
or verifier processes it is policy, and processing must be whole, the parents included (§5.7). Retrieval reaches an
address a credential names (§7.1) and tells a publisher which credential is used (§8.3, §8.4), and rendering brings
risks of its own, such as circular `extends` and SVG templates (§7.4, §7.10).

`vct#integrity` is integrity metadata in W3C Subresource Integrity syntax, such as `sha256-<base64 digest>`; a
consumer checks a retrieved document against it with the strongest algorithm it supports, and rejects the document
on a mismatch or when it supports none (§6). `aka_vcts` is a non-empty array of further types without the `vct`
value, and a credential is of each type `vct` and `aka_vcts` name (§2.2.2.2).

## Decision

**The library neither retrieves nor applies SD-JWT VC Type Metadata, its display, rendering or claim metadata, and has
no schema to validate; the verifier reads `vct`, `aka_vcts` and `vct#integrity` from the signed payload, checks their
shape, and checks `vct#integrity` against a Type Metadata document only when the caller supplies its octets.**

1. **Out of scope.** Retrieval by any method of §5.3, `extends` (§5.4), display and rendering (§5.5), claim metadata
   (§5.6) and the processing of §5.7. An application that processes type metadata does so from the verified
   credential.
2. **The types.** The verification result exposes `vct` and `aka_vcts`, empty when absent. An `aka_vcts` that isn't a
   non-empty array of strings, or that holds the `vct` value, refuses the credential with `invalid_credential_type`.
   Matching a credential to a requested type is the caller's, by ordinal comparison with `vct` and each `aka_vcts`
   value.
3. **The shape of `vct#integrity`.** When present, it is a string of one or more hash expressions, each
   `<algorithm>-<base64 digest>` with optional `?` options, separated by spaces, else `invalid_vct_integrity`; an
   algorithm the verifier doesn't know is allowed in the shape, since only a comparison needs one it knows.
4. **The comparison.** When the caller supplies a Type Metadata document's octets in the verification parameters and
   the credential has `vct#integrity`, the verifier hashes the octets with the strongest of `sha512`, `sha384` and
   `sha256` that an expression names, through the platform hashes (ADR-1555), compares in fixed time with each digest
   of that algorithm, and refuses the credential with `vct_integrity_mismatch` when none matches or no expression
   names one of the three. A document supplied for a credential without `vct#integrity` is ignored, and the verifier
   never parses the document or follows its `extends`.
5. **The codes.** `invalid_credential_type`, `invalid_vct_integrity` and `vct_integrity_mismatch` join
   `SdJwtVerificationFailureCodes`.

## Options considered

- **(a) Retrieve and process type metadata through `NCode.Jose.Discovery`.** Rejected: §5.7 leaves it to policy, a
  fetch reaches an address the credential names and tells its publisher about it, and `extends` chains, claim
  metadata and SVG rendering are a wallet's concerns, not a token library's.
- **(b) Ignore `vct#integrity`.** Rejected: a caller that holds the document wants the comparison, and #147 asks for
  it.
- **(c) Refuse a credential with `vct#integrity` unless the caller supplies the document.** Rejected: §6 applies to a
  retrieved document, and a verifier that retrieves none has nothing to compare.
- **(d) Validate claims against a JSON Schema.** Rejected: draft 28 defines no schema member.
- **(e) The shapes always, and the comparison against a document the caller supplies.** Chosen.

## Consequences

- #147 exposes the types, checks the shapes and compares a supplied document, with a test whose digest doesn't match.
- Smell: an HTTP request for a `vct`, a type matched through `extends`, or a document parsed by the verifier.

## References

- [draft-ietf-oauth-sd-jwt-vc-28](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.html), read on
  2026-12-13, and [W3C Subresource Integrity](https://www.w3.org/TR/SRI/)
- [ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md):
  Selective Disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator
  — the SD-JWT verifier and the SD-JWT VC profile
- [ADR-1555](1555-a-hash-algorithm-is-the-frameworks-hashalgorithmname-and-an-encoding-chosen-by-name-is-a-registered-strategy.md):
  A hash algorithm is the framework's HashAlgorithmName, and an encoding chosen by name is a registered strategy
  — the platform hashes
- `src/NCode.Jwt.SdJwt/Verification/SdJwtVerificationFailureCodes.cs`
- [#146](https://github.com/NCodeGroup/Jose/issues/146) (this decision)
