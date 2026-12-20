# 1681. The JOSE serializer writes a JWS's x5c from its signing key's certificates when the signature's options ask

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group

## Context

The `x5c` header parameter (RFC 7515 §4.1.6) carries the signing key's X.509 certificate, then the certificates of its
issuers, each as the base64 of its DER, so a verifier takes the key from the chain once it builds to a trust anchor
the verifier names. NCode.Jose reads it for any JWT through `IX509ChainKeyResolver` and `UseX509CertificateChain`
([ADR-1677](1677-the-x5c-key-resolver-is-a-service-of-the-jwt-library-that-addjwtlibrary-registers.md)), which build
the chain through `X509AnchoredChain`
([ADR-1668](1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md)).
A key made from a certificate is an `AsymmetricSecretKey` whose `CertificateRawData` and `IssuerCertificatesRawData`
hold the chain.

The JOSE serializer derives the protected header parameters that follow from a signature's credentials, `alg` and,
when `AddKeyIdHeader` asks, `kid`, each replacing the caller's, and writes beside them each parameter a caller puts
in `JoseSignatureOptions.ProtectedHeaders`, which `JwtEncodingParameters.ExtraSignatureHeaderClaims` fills for a JWT.
Three callers sign a JWS whose header can carry `x5c`: a caller of `IJoseSerializer`, `DefaultJwtEncoder` for a JWT
and `DefaultSdJwtIssuer` for the issuer-signed JWT of an SD-JWT, and each needs the same chain from its signing key,
so `x5c` needs one writer that all three reach. The COSE family has such a writer: `DefaultCoseSerializer` writes
`x5chain` from the signing key when the signer's options ask, and `CwtIssuanceParameters.CertificateHeaders` passes
the request through
([ADR-1654](1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md)).

## Decision

**`JoseSignatureOptions.IncludeCertificateChain` asks the JOSE serializer to write the signature's protected `x5c`
from its signing key's certificates; `JwtEncodingParameters.IncludeCertificateChain` and
`SdJwtIssuanceOptions.IncludeCertificateChain` pass the request through, and no other product code builds `x5c`.**

1. **The writer.** `JoseSerializer` writes `x5c` while it builds a signature's protected header, in the compact and
   the JSON serializations alike: the key's certificate first, then its issuers' certificates in the key's order,
   each as the standard base64 of its DER. It replaces an `x5c` that the caller's `ProtectedHeaders` hold, as `alg`
   and `kid` replace the caller's. A signing key that isn't an `AsymmetricSecretKey` carrying its certificate fails
   the encoding with a `JoseException`.
2. **The JWT encoder.** `JwtEncodingParameters.IncludeCertificateChain`, `false` by default, sets the option on the
   signature `DefaultJwtEncoder` makes, the inner token of a Nested JWT. Before it signs, the encoder refuses the
   option without `SigningCredentials` whose key carries its certificate, with an `ArgumentException` naming
   `parameters`.
3. **The SD-JWT issuer.** `DefaultSdJwtIssuer` sets the option from `SdJwtIssuanceOptions.IncludeCertificateChain`
   and builds no header of its own. It refuses a signing key without its certificate with an `ArgumentException`
   naming `options` before it reads the claims, as it refuses its other options.
4. **The protected `x5c` alone.** No `x5t#S256`, `x5u` or unprotected `x5c` is written: a compact JWS has no
   unprotected header, and the readers NCode.Jose ships take the key from the protected `x5c` alone.

## Options considered

- **(a) A builder of `x5c` in the JWT encoder and another in the SD-JWT issuer.** Rejected: two copies of one header's
  shape, and a JWS signed through `IJoseSerializer` would still build its own.
- **(b) A public helper that builds the header from a key, which each caller merges into its headers.** Rejected: a
  public type for a value the serializer derives from credentials it holds, as it derives `kid`, and each caller
  must remember to merge it.
- **(c) An enumeration of certificate headers, as COSE's `CoseCertificateHeaders`.** Rejected: RFC 9360 gives COSE a
  protected or an unprotected chain and a thumbprint to choose from, while a compact JWS carries a protected header
  alone and no reader here takes a thumbprint; a record of its own adds one when a reader needs it.
- **(d) The serializer writes `x5c` when the signature's options ask, and the issuers pass the request through
  (chosen).** One writer, beside `alg` and `kid`, as `DefaultCoseSerializer` is the one writer of `x5chain`.

## Consequences

- A JWT issuer sets `IncludeCertificateChain` and builds no `x5c` of its own, and the token validates under
  `UseX509CertificateChain` with the trust anchor the chain ends at.
- `JoseSignatureOptions.IncludeCertificateChain` and `JwtEncodingParameters.IncludeCertificateChain` are public
  properties of `NCode.Jose.Abstractions` and `NCode.Jwt.Abstractions`, which their public API files list.
- Smell: product code other than `JoseSerializer` that builds an `x5c` value from a key's certificates, or an issuer
  option that writes `x5c` without passing through `JoseSignatureOptions`.

## References

- [ADR-1654](1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md):
  A COSE signer's x5chain supplies its key only once the caller's X509ChainPolicy builds it to the caller's own trust
  anchors
  — the COSE serializer's `x5chain`, the same design in the COSE family
- [ADR-1668](1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md):
  One type of NCode.Jose.Abstractions builds every x5c and x5chain to the caller's own trust anchors and states the rule
  their policy obeys,
  and [ADR-1677](1677-the-x5c-key-resolver-is-a-service-of-the-jwt-library-that-addjwtlibrary-registers.md) — the
  reading of `x5c` that the written chain feeds
- [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) §4.1.6
- `src/NCode.Jose/JoseSerializer.Jws.Encode.cs`, `src/NCode.Jwt/Encoding/DefaultJwtEncoder.cs` and
  `src/NCode.Jwt.SdJwt/Issuance/DefaultSdJwtIssuer.cs`
- [#280](https://github.com/NCodeGroup/Jose/issues/280) (this decision)
