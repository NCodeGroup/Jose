# 1714. A key's exported public JSON Web Key carries its certificate chain and SHA-256 thumbprint

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1592

## Context

ADR-1592 decision 4 has a JSON Web Key projection export a key's public half as a `JsonWebKey` carrying its `kid`,
`use` and `alg`. A key can carry a certificate and the certificates of its issuers, and a projection's read side
keeps the leaf of an `x5c` member, but an export that writes no `x5c`, `x5t` or `x5t#S256` drops the certificate of a
certificate-bound key that `JsonWebKeySetEndpoint` publishes, and a relying party that matches a key by its
certificate, such as by RFC 8705 §2.2's thumbprint, can't use the published key. NCode.Secrets 1.12.0's
`AsymmetricSecretKey` lists the chain as `CertificateChainRawData` and hashes the certificate with
`TryComputeCertificateHash`.

## Decision

The public JSON Web Key that a projection exports for a key that carries a certificate holds `x5c`, the key's
certificate then its issuers, each the base64 of its DER (RFC 7517 §4.7), and `x5t#S256`, the base64url SHA-256
hash of the key's certificate (RFC 7517 §4.9). A key without a certificate exports neither. The RSA, EC, AKP and OKP
projections write them; the symmetric projection exports no public key. No projection writes `x5t`, the SHA-1
thumbprint (RFC 7517 §4.8), which RFC 7517 leaves optional. The read side keeps the `x5c` leaf alone, as ADR-1592
decision 4 says.

## Options considered

- **`x5c` and `x5t#S256` (chosen).** The chain lets a relying party build and check the certificate path, and the
  SHA-256 thumbprint matches the key by its certificate without parsing it.
- **`x5c` alone.** A relying party that matches by thumbprint hashes the leaf itself.
- **`x5c`, `x5t` and `x5t#S256`.** `x5t` is a SHA-1 hash, which no specification Jose implements needs.

## Consequences

- A published JWKS reads back to a key with the same leaf certificate.
- A JWKS grows by the size of each key's chain, so a host that publishes keys with long chains publishes larger sets.
- OKP's read side ignores `x5c`, so an OKP key read from a JWKS carries no certificate.

## References

- [ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)
  decision 4, which this record amends.
- RFC 7517 §4.7 to §4.9; RFC 8705 §2.2.
- [#498](https://github.com/NCodeGroup/Jose/issues/498).
