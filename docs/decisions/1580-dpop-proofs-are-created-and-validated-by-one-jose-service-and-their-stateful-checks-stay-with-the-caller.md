# 1580. DPoP proofs are created and validated by one JOSE service, and their stateful checks stay with the caller

- **Status:** Accepted (amended by 1592, 1627, 1659, 1661)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

DPoP (RFC 9449) proves that a caller holds a key by a JWS proof on each HTTP request, which a client creates and a
server validates. These forces shape where the proof's code lives:

- **One proof can be checked on its own.** Its structure, signature, HTTP binding, freshness and access-token hash
  depend on the proof, the request and the clock alone.
- **Some checks need state.** Replay of a proof, the server nonce and the binding of a token to the proof's key need
  state that the caller holds, such as a store of the proofs it has seen.
- **Without one service each caller repeats the proof.** Every client and every server would build the same JWS and
  repeat the same checks, and the copies would drift.

This record holds
[NCodeGroup/identity ADR-1176](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1176-dpop-proofs-are-created-and-validated-by-a-jose-service.md),
for the product's code, read at `v0.8.1` on 2026-12-06.

## Decision

**`IDPoPProofService` creates and validates every DPoP proof. It checks everything one proof proves on its own, in a
fixed order, and leaves the replay, nonce and binding checks to the caller, which holds their state.**

1. **One service.** `IDPoPProofService` (`NCode.Jose.Abstractions`, namespace `NCode.Jose.DPoP`) owns RFC 9449
   proofs, and `AddJoseLibrary` registers `DefaultDPoPProofService` with `TryAddSingleton`, so every caller creates
   and validates proofs through one service.
2. **Creation.** `CreateProofAsync(DPoPProofCreationOptions, CancellationToken)` signs a proof with an asymmetric
   `JoseSigningCredentials` through the asynchronous signing of
   [ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md). It
   throws `ArgumentException` for a key that is not asymmetric, a key whose public key cannot be exported as a JSON
   Web Key, and an HTTP URI that is not an absolute `http` or `https` URI. The header is `typ` `dpop+jwt`, `alg` and
   the key's exported public `jwk`, with no `kid`. The claims are `htm`, `htu` without its query and fragment, a `jti`
   of 16 random bytes in base64url, `iat` from `TimeProvider`, and `ath` and `nonce` when given.
3. **The result of validation.** `TryValidateProof(string, DPoPProofValidationParameters, out DPoPProof?, out string?)`
   returns a `DPoPProof` (`Algorithm`, `PublicKey`, `JwkThumbprint`, `Jti`, `IssuedAt`, `Nonce`) or a reason fit for an
   `error_description`. `DPoPProofValidationParameters` carries the request's `HttpMethod` and `HttpUri`, the caller's
   `AllowedAlgorithms` and `Lifetime`, and the `AccessToken` the proof accompanies, if any.
4. **The order of validation.** It checks the compact structure, then `typ`, and refuses any `crit` header, because it
   understands no JWS extension. Then `alg`, which must be in the caller's allow-list and name a registered signature
   algorithm that accepts only asymmetric keys, so a MAC or `none` is never accepted. Then the `jwk`, which carries no
   private member
   ([ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md))
   and is imported through the key-type catalog's descriptor for its `kty`
   ([ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)),
   and whose key type and size or curve must fit the algorithm
   ([ADR-1392](1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md)).
   Then the signature, by the algorithm's own verification after an exact size check, and the JWK thumbprint
   ([ADR-1571](1571-a-jwk-thumbprint-refuses-the-hash-names-hashalgorithmnameextensions-refuses.md)). Last the claims:
   `htm` equals the method; `htu` equals the request URI once both drop their query and fragment, and both are
   absolute `http` or `https` URIs; `ath` matches the access token when one is given
   ([ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md));
   `jti` is present; and `iat` is a valid NumericDate
   ([ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md))
   within `Lifetime` of the time.
5. **The stateful checks stay with the caller.** The caller passes its policy in (`AllowedAlgorithms`, `Lifetime`),
   answers a refusal with its protocol's error, such as `invalid_dpop_proof`, runs the server-nonce challenge, records
   each `(jkt, jti)` against replay, and binds a token to the proof's thumbprint. The service holds no state.
6. **One vocabulary.** `JoseTokenTypes.DPoPJwt` and `JoseClaimNames.Payload.Htm`, `.Htu` and `.Ath` name the proof's
   members. The HTTP header names `DPoP` and `DPoP-Nonce` belong to the caller's transport.

## Options considered

- **Each caller creating and checking proofs itself.** Rejected: the cryptographic checks repeat and drift.
- **A service that also keeps the replay and nonce state.** Rejected: that state lives in the caller's storage, and
  the answer to a missing nonce is an HTTP challenge the caller writes.
- **A key parser and verifier of DPoP's own.** Rejected: the key-type catalog and the signature algorithms import and
  verify every key type, and a parallel path drifts.
- **One stateless service over the catalog and the algorithms (chosen).**

## Consequences

- Every asymmetric key type and signature algorithm a host registers works for DPoP without a change here.
- A server still implements the replay and nonce checks.
- Smell: code outside the service that parses or signs a `dpop+jwt`, or a proof service that stores a `jti`.

## References

- [NCodeGroup/identity ADR-1176](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1176-dpop-proofs-are-created-and-validated-by-a-jose-service.md)
  — the whole record, split from it
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the key-type catalog that imports the proof's `jwk`
- [ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md):
  A NumericDate and a whole number a remote party sends are read strictly through the readers of NCode.Jose.Json
  — the strict reading of `iat`
- [ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md) —
  the asynchronous signing
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — the base64url text of `jti` and `ath`
- [ADR-1571](1571-a-jwk-thumbprint-refuses-the-hash-names-hashalgorithmnameextensions-refuses.md) — the JWK thumbprint
- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) —
  the public-only JWK
- [ADR-1392](1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md) —
  the key's fit to its algorithm
- [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) — OAuth 2.0 Demonstrating Proof of Possession (DPoP)
- `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs` — the service
- [#52](https://github.com/NCodeGroup/Jose/issues/52) (this decision)
