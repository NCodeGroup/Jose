# Specification Examples

The examples the JOSE specifications publish, which the tests in this folder check the packages against. Each `.json`
file holds one example, which `SpecificationExample` reads, and the build copies this folder beside the test assembly.

A data file is named for its specification and section and holds one JSON object: `specification` and `section` name
its source; `keys` lists its keys, each the JWK the specification publishes or the name of the data file whose keys
the example uses; `payload` is its payload, base64url-encoded; `detached` is `true` when its serializations leave out
the payload; `compact`, `flattened` and `general` are the serializations the specification gives; and `thumbprint` is
the JWK SHA-256 Thumbprint the specification gives for its key. Each value is copied without the line breaks and
spaces the specification adds for display (RFC 7520 §1.1).

Each serialization verifies with each of its keys, and each one that carries its payload, all but the detached ones,
fails once that payload is altered. Where the algorithm is deterministic, HMAC and RSASSA-PKCS1-v1_5, signing each
published JWS Signing Input produces the published signature.

## Sources

- [RFC 7515 Appendix A](https://www.rfc-editor.org/rfc/rfc7515#appendix-A): `rfc7515-appendix-a.1.json`,
  `rfc7515-appendix-a.2.json`, `rfc7515-appendix-a.3.json`, `rfc7515-appendix-a.4.json`, `rfc7515-appendix-a.6.json`
  and `rfc7515-appendix-a.7.json`.
- [RFC 7519 §3.1](https://www.rfc-editor.org/rfc/rfc7519#section-3.1): `rfc7519-section-3.1.json`.
- [RFC 7520 §3](https://www.rfc-editor.org/rfc/rfc7520#section-3), its example keys: `rfc7520-section-3.1.json`,
  `rfc7520-section-3.2.json`, `rfc7520-section-3.3.json`, `rfc7520-section-3.4.json`, `rfc7520-section-3.5.json` and
  `rfc7520-section-3.6.json`.
- [RFC 7520 §4](https://www.rfc-editor.org/rfc/rfc7520#section-4): `rfc7520-section-4.1.json`,
  `rfc7520-section-4.2.json`, `rfc7520-section-4.3.json`, `rfc7520-section-4.4.json`, `rfc7520-section-4.5.json`,
  `rfc7520-section-4.6.json`, `rfc7520-section-4.7.json` and `rfc7520-section-4.8.json`.
- [RFC 7638 §3.1](https://www.rfc-editor.org/rfc/rfc7638#section-3.1): `rfc7638-section-3.1.json`.

## Skipped

- RFC 7515 Appendix A.5 and RFC 7519 §6.1, the unsecured JWS and JWT: their `alg` is `none`, which the packages don't
  implement ([ADR-1282](../../../docs/decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)).
- RFC 7519 Appendix A, the encrypted and the nested JWT: both encrypt with `RSA1_5`, which the packages don't implement
  ([ADR-1282](../../../docs/decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)).
