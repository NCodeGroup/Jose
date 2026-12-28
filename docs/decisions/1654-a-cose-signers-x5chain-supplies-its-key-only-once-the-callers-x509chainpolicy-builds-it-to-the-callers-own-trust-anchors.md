# 1654. A COSE signer's x5chain supplies its key only once the caller's X509ChainPolicy builds it to the caller's own trust anchors

- **Status:** Accepted (amended by 1668 and 1730)
- **Date:** 2026-12-13
- **Deciders:** NCode Group
- **Amends:** 1409

## Context

[RFC 9360](https://www.rfc-editor.org/rfc/rfc9360) §2, read on 2026-12-13, gives COSE `x5chain` (33), one DER
certificate as a byte string or two or more in an array, end-entity first; `x5t` (34), an array of a hash algorithm,
SHA-256 at least, and the end-entity certificate's hash; and `x5u` (35), a URI. Their certificates are untrusted input,
and the end-entity certificate must be integrity protected by COSE. §5 asks for path validation against the
application's own trust anchors and for the key to be checked against the algorithm.
[ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
decision 10 carries these labels unprocessed. A key carries its certificate and its issuers'
([ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md)),
an SD-JWT VC's `x5c` builds only to anchors the caller names
([ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md)
decision 3), and the JWT validator refuses a certificate outside its validity as `invalid_certificate`.

## Decision

**A signer writes its key's certificates as `x5chain` or `x5t` on request; a verifier that sets an `X509ChainPolicy`
trusting only its own anchors has a layer's `x5chain` build to them and verifies that layer with the end-entity
certificate's key alone; each certificate failure has a code of its own.**

1. **Shapes.** Every layer refuses, as `invalid_header`, an `x5chain` that is neither a byte string nor an array of
   two or more, an `x5t` that is not an array of an integer or text and a byte string, and an `x5u` that isn't text.
   `x5bag` and the static key agreement labels stay unprocessed.
2. **Writing.** `CoseCertificateHeaders`, on `CoseEncodingOptions` for a `COSE_Sign1` and on `CoseSigner` for a
   `COSE_Signature`, asks for `ProtectedChain`, `UnprotectedChain` with a protected SHA-256 `x5t`, or `Thumbprint`
   alone. The chain is the key's certificate then its issuers; the key must carry a certificate, the caller may not set
   `x5chain` or `x5t` beside it, and every other message refuses a value other than `None`. `CoseCertificateHeaders` is
   an `enum` under [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) decision 2: its members are the
   layouts this library's writer produces, each a branch of that writer, so no other package can need another, and a
   new layout, such as a SHA-384 `x5t`, is a change to the writer anyway. A caller that wants another layout sets
   `None` and writes `x5chain` or `x5t` in its own header parameters.
3. **The policy.** With `CoseVerificationParameters.CertificateChainPolicy` `null`, an `x5chain` supplies no key. A
   policy that isn't `CustomRootTrust`, or whose `CustomTrustStore` is empty, is an `ArgumentException` before the
   message is read, and so is one whose `VerificationFlags` contain `AllowUnknownCertificateAuthority`,
   `IgnoreInvalidBasicConstraints`, `IgnoreNotTimeValid` or `IgnoreInvalidPolicy`: each lets a chain build that the
   caller's anchors and the certificates' own validity would refuse. The revocation flags stay the caller's choice. One
   public check in `NCode.Cose.Abstractions`, `CoseCertificateChainPolicy.ThrowIfUnsafe`, states this rule, and the
   serializer and the CWT validator both call it, so every implementation applies one rule
   ([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
   decision 1). The library builds with copies of the policy, the other `x5chain` certificates in their `ExtraStore`,
   at the serializer's time when `VerificationTimeIgnored` is set, and with `DisableCertificateDownloads` set, so a
   missing issuer is never downloaded. The first copy checks no revocation, so that build reads only what the message
   and the policy hold; only once it has built to an anchor does a second copy check revocation with the policy's
   `RevocationMode`, `RevocationFlag` and `UrlRetrievalTimeout`. An `Online` policy therefore fetches only the
   revocation addresses of certificates the caller's anchors vouch for, never an address an untrusted certificate in
   the message names.
4. **Which key.** With a policy, a `COSE_Sign1` or `COSE_Signature` that carries `x5chain` verifies with its end-entity
   certificate's key alone, never one of `Keys`; a layer without one uses `Keys` (ADR-1409 decision 7).
5. **The checks, in order.** An unprotected `x5chain` without a protected `x5t`, or a certificate that isn't DER:
   `invalid_header`; an `x5t` that isn't the SHA-256, SHA-384 or SHA-512 hash of the end-entity certificate:
   `certificate_thumbprint_mismatch`; that certificate outside its validity at the verification time, with no clock
   skew: `invalid_certificate`; its key unreadable or unfit for the algorithm: `certificate_key_mismatch`; a chain that
   doesn't build: `untrusted_certificate`; then the signature. A `COSE_Sign` skips a signature whose certificates fail,
   and reports `invalid_signature` if another had a key to try, else the first certificate failure.
6. **`x5u`** is checked for its shape, read as text through `CoseValue`, and never fetched.
7. **CWT.** `CwtValidationParameters.CertificateChainPolicy` is checked by `CoseCertificateChainPolicy.ThrowIfUnsafe`
   before the token is read, is a key source (ADR-1410 decision 3), and passes to the COSE layer;
   `CwtIssuanceParameters.CertificateHeaders` passes to it too.
8. **Telemetry.** The codes are `CoseException` codes, recorded as `error.type` (ADR-1638 decision 3).

## Options considered

- **(a) Trust anchors as a collection, as ADR-1652 has.** Rejected: `X509ChainPolicy` holds the anchors, the time, the
  revocation mode and the application policies in the platform's own shape.
- **(b) The platform's trust store.** Rejected: a public web anchor would vouch for any signer.
- **(c) One code for every certificate failure.** Rejected: each failure needs a different remedy.
- **(d) Fetching `x5u`, or letting the chain build download a missing issuer.** Rejected: the sender would choose an
  address the verifier fetches.
- **(e) Looking up a caller's key by `x5t`, as the JWT resolver does.** Rejected: COSE tries every candidate key.
- **(f) A certificate protected only through the external data.** Rejected: the verifier can't see that it is.
- **(g) Refusing `RevocationMode.Online`.** Rejected: revocation is the caller's choice, and the first, offline build
  already keeps an untrusted certificate from naming an address the verifier fetches.
- **(h) A copy of the policy check in each package that applies it.** Rejected: a change to one copy could leave the
  other accepting a policy the first refuses.
- **(i) The policy, the checks and the codes above.** Chosen.

## Consequences

- A signer is verified against a root the caller trusts, without its key on file; a sender that protects its
  certificate only through the external data is refused.
- Smell: a key taken from `x5chain` without a policy, a policy that reaches the system store, a fetch of `x5u`, a chain
  build that downloads a certificate or checks revocation before the chain has built to an anchor, or a second copy of
  the policy check.

## References

- [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360) §2 and §5, read on 2026-12-13
- [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md) and
  [ADR-1638](1638-no-token-claim-key-identifier-key-material-header-value-or-exception-message-reaches-telemetry-and-a-failure-is-recorded-as-its-code.md)
- [ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md) and
  [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
- `src/NCode.Cose/Messages/CoseCertificateResolver.cs`, `src/NCode.Cose/Messages/CoseX509Headers.cs` and
  `src/NCode.Cose.Abstractions/CoseCertificateChainPolicy.cs`
- [#152](https://github.com/NCodeGroup/Jose/issues/152) (this decision)
