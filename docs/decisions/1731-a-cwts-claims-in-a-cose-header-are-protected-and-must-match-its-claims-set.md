# 1731. A CWT's claims in a COSE header are protected and must match its claims set

- **Status:** Accepted
- **Date:** 2026-12-28
- **Deciders:** NCode Group
- **Amends:** 1409

## Context

[ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
carries the `CWT Claims` header parameter unprocessed (decision 10). [RFC 9597](https://www.rfc-editor.org/rfc/rfc9597)
§2, read on 2026-12-28, gives it label 15 and the value of a map from claim keys, integers or text, to claim values. It
lets a recipient read claims, such as `iss` or `sub`, before it verifies or decrypts the message, and asks that it be
protected and occur once, in either bucket. When a claim is in both the header and the payload, the recipient must
check that the two are identical. RFC 9597 publishes no test vectors
([#580](https://github.com/NCodeGroup/Jose/issues/580)).

## Decision

**A CWT carries header claims only in a protected `CWT Claims` parameter, and each must be in its claims set with the
same value; a token that breaks either rule is refused.**

1. **Shape, amends ADR-1409 decision 10.** In any COSE message, a `CWT Claims` parameter that isn't a map whose labels
   are integers or text is `invalid_header`, on reading and on writing. Otherwise COSE carries it in either bucket, as
   RFC 9597 allows: a COSE message need not hold a CWT.
2. **Issuance.** `CwtIssuanceParameters.HeaderClaims` names the claims a token also carries in the protected
   `CWT Claims` parameter of its signed or authenticated layer. The issuer copies each from the claims set it built, so
   the two match, and refuses with `ArgumentException` a name the claims set doesn't hold. An encryption layer carries
   none.
3. **Validation.** After the token's COSE layers verify and its claims set is read, a layer the validator read, the signer
   layers of a COSE_Sign message and the recipient layers included, whose
   `CWT Claims` parameter is unprotected, or whose header claim is not in the claims set with the same encoded bytes,
   fails with `invalid_header_claims`. The validator checks the parameter itself, so a layer may list it in `crit`.
   The policy's checks read the claims set alone, and a validated token's header claims are in its `Message` headers.

## Options considered

- **(a) Refusing an unprotected `CWT Claims` in every COSE message.** Rejected: RFC 9597 allows it, and the rule
  belongs to the CWT, whose validator refuses it.
- **(b) Accepting a header claim that the claims set lacks.** Rejected: the policy reads the claims set alone, so such a
  claim would reach a caller unchecked.
- **(c) Comparing decoded values.** Rejected: the claims set and the header are each signed as encoded, and the issuer
  writes one encoding.
- **(d) Writing header claims on the encryption layer.** Rejected: anyone who holds the token could read the claims
  that its encryption keeps private.
- **(e) The rules above.** Chosen.

## Consequences

- A recipient reads a token's issuer or subject from its protected header before it verifies the token, to choose a
  key, and the validator refuses a token whose header claims differ from its claims set.
- A test builds RFC 9597 tokens from RFC 8392's claims, since RFC 9597 has no vectors.
- Smell: a policy check that reads a header claim, or a token accepted whose header claim is not in its claims set.

## References

- [RFC 9597](https://www.rfc-editor.org/rfc/rfc9597) §2, read on 2026-12-28
- `src/NCode.Cose/Messages/CoseHeaderPolicy.cs`, `src/NCode.Cwt/Validation/CwtHeaderClaimsChecker.cs`
- [#580](https://github.com/NCodeGroup/Jose/issues/580) (this decision)
