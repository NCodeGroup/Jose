# 1581. A certificate key carries its issuers' certificates, and one factory method builds it from a whole chain

- **Status:** Moved to [NCodeGroup/Secrets ADR-1581](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

A client that authenticates with a TLS client certificate (RFC 8705) presents its certificate and the certificates of
the authorities that issued it, so a server that trusts only the root builds the chain (RFC 8446 §4.4.2). These forces
shape how the key model holds that chain:

- **The key holds its own certificate.** The key model's asymmetric key carries its certificate beside its key
  material (decision 6 of
  [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)),
  and a client that presents the certificate needs its issuers beside it.
- **A PKCS#12 file loads as a collection.** The key's certificate comes with its private key, the issuers'
  certificates come without, and the collection has no fixed order.
- **The issuers' certificates are public.** They hold no private material, so protecting them like the key would only
  cost a decryption to read them.

This record holds decisions 4, 5 and 10 of
[NCodeGroup/identity ADR-1300](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1300-the-protocol-client-authenticates-with-a-key-rings-tls-client-certificate-and-its-issuers-certificates.md),
for the product's code, read at `v0.8.1` on 2026-12-06.

## Decision

**An asymmetric key carries the certificates of the authorities that issued its certificate, as public DER beside its
own, and `ISecretKeyFactory.Create(KeyMetadata, X509Certificate2Collection)` builds such a key from a whole chain,
taking the one certificate with a private key as the key's own.**

1. **The issuers live on the key.** `AsymmetricSecretKey.IssuerCertificatesRawData` is the list of DER-encoded
   certificates of the authorities that issued `CertificateRawData`, such as an intermediate CA's, in the order given,
   and empty by default. They are public, so they are not protected the way the private key is
   ([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
   `ExportIssuerCertificates()` returns them as an `X509Certificate2Collection` that the caller owns and disposes. The
   RSA and ECC key constructors take the list as an optional last parameter.
2. **One factory method takes a whole chain.** `ISecretKeyFactory.Create(KeyMetadata, X509Certificate2Collection)`
   accepts what loading a PKCS#12 file returns. Exactly one certificate holds a private key: it is the key's own
   certificate. Every other certificate, except a copy of that one, becomes an issuer certificate, in the order given.
   No certificate with a private key, or more than one, throws `ArgumentException`, because the key's certificate
   would be ambiguous. `Create(KeyMetadata, X509Certificate2)` builds a key from one certificate and gives it no
   issuers.
3. **Stored material carries no issuers.** A stored key's material is one encoding (ADR-1560 decision 4): a PKCS#8
   private key without a certificate, an SPKI public key or one X.509 certificate. Only a key built in memory from
   certificates carries issuers, and a host that stores a key and reads it back gets none.

## Options considered

- **The issuers held in the TLS client's configuration, apart from the key.** Rejected: the key and its chain rotate
  together, and two places drift.
- **A factory method that takes the key's certificate and a list of issuers.** Rejected: every caller would sort a
  PKCS#12 collection itself, while the private key marks the key's own certificate unambiguously.
- **Taking the first certificate of the collection as the key's own.** Rejected: PKCS#12 fixes no order.
- **Issuers on the key and one method over the whole collection (chosen).**

## Consequences

- A client presents its chain from the key alone.
- A host that needs the chain after storing a key builds the key again from its certificates.
- Smell: code that picks a key's certificate by its position in a collection, or that protects issuer certificates as
  private material.

## References

- [NCodeGroup/identity ADR-1300](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1300-the-protocol-client-authenticates-with-a-key-rings-tls-client-certificate-and-its-issuers-certificates.md)
  — decisions 4, 5 and 10, split from it
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — the protection of private material, which issuer certificates do not need
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — the asymmetric key's certificate and the stored encodings
- `src/NCode.Jose.Secrets.Abstractions/Keys/AsymmetricSecretKey.cs` — the issuers
- `src/NCode.Jose.Secrets/KeyMaterial/DefaultSecretKeyFactory.cs` — the chain
- [#52](https://github.com/NCodeGroup/Jose/issues/52) (this decision)
