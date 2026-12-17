# Specification Examples

The examples the JOSE specifications publish, which the tests in this folder check the packages against. Each `.json`
file holds one example, which `SpecificationExample` reads, and the build copies this folder beside the test assembly.

A data file is named for its specification and section and holds one JSON object: `specification` and `section` name
its source; `keys` lists its keys, each the JWK the specification publishes or the name of the data file whose keys
the example uses; `payload` is its payload, base64url-encoded; `detached` is `true` when its serializations leave out
the payload; `compact`, `flattened` and `general` are the serializations the specification gives; and `thumbprint` is
the JWK SHA-256 Thumbprint the specification gives for its key. Each value is copied without the line breaks and
spaces the specification adds for display (RFC 7520 §1.1).

A JWE example holds `plaintext`, the plaintext its serializations encrypt, in place of `payload`, and `cek`, the content
encryption key the specification gives, both base64url-encoded. A PBES2 example's key is its password, written as an
`oct` key whose `k` is the password's UTF-8 octets, base64url-encoded. RFC 7520 §5.5 and §5.6 give their general JWE
JSON serialization without a `recipients` member, and the data files keep it as given.

Each JWS serialization verifies with each of its keys, and each one that carries its payload, all but the detached
ones, fails once that payload is altered. Where the algorithm is deterministic, HMAC and RSASSA-PKCS1-v1_5, signing
each published JWS Signing Input produces the published signature.

Each JWE serialization decrypts with each of its keys to the published plaintext, and fails once its authentication
tag is altered. The JOSE serializer draws a JWE's content encryption key and initialization vector itself, so no test
encrypts a whole JWE again; the algorithms take them as inputs instead. Encrypting the plaintext with the published
content encryption key and the serialization's initialization vector produces its published ciphertext and
authentication tag, in every example but RFC 7520 §5.9, which compresses its plaintext with DEFLATE, whose output
another compressor need not reproduce ([RFC 7520 Erratum 7680](https://www.rfc-editor.org/errata/eid7680)). Wrapping
the published content encryption key with AES Key Wrap produces the recipient's published encrypted key. Every other
key management algorithm only decrypts: RSAES-OAEP, AES GCM key wrap, ECDH-ES and PBES2 each draw a random value no
test can fix, its seed, its initialization vector, its ephemeral key or its salt input, and `dir` encrypts no key.

A data file that gives no serialization is a key example, whose keys are checked on their own. A public key, an RSA or
EC key without a `d` member, parses as a JSON Web Key that writes its published members back and, imported into the
key model through its key type's projection, exports them again, all but `x5c`; a key example whose keys are all public
parses as a JWK Set that writes them back. A private key, one with a `d` member, and a symmetric `oct` key are refused
as a JSON Web Key, which holds only public members
([ADR-1573](../../../docs/decisions/1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)).
Created in the key model from its members, a private key exports its published public key members, and a symmetric key
exports no JSON Web Key and gives back its published `k`. A published thumbprint is computed again from its key.

## Sources

- [RFC 7515 Appendix A](https://www.rfc-editor.org/rfc/rfc7515#appendix-A): `rfc7515-appendix-a.1.json`,
  `rfc7515-appendix-a.2.json`, `rfc7515-appendix-a.3.json`, `rfc7515-appendix-a.4.json`, `rfc7515-appendix-a.6.json`
  and `rfc7515-appendix-a.7.json`.
- [RFC 7516 Appendix A](https://www.rfc-editor.org/rfc/rfc7516#appendix-A): `rfc7516-appendix-a.1.json`,
  `rfc7516-appendix-a.3.json`, `rfc7516-appendix-a.4.json` and `rfc7516-appendix-a.5.json`.
- [RFC 7517 §3](https://www.rfc-editor.org/rfc/rfc7517#section-3): `rfc7517-section-3.json`.
- [RFC 7517 Appendix A](https://www.rfc-editor.org/rfc/rfc7517#appendix-A): `rfc7517-appendix-a.1.json`,
  `rfc7517-appendix-a.2.json` and `rfc7517-appendix-a.3.json`.
- [RFC 7517 Appendix B](https://www.rfc-editor.org/rfc/rfc7517#appendix-B): `rfc7517-appendix-b.json`.
- [RFC 7517 Appendix C.1](https://www.rfc-editor.org/rfc/rfc7517#appendix-C.1), the plaintext RSA private key:
  `rfc7517-appendix-c.1.json`.
- [RFC 7517 Appendix C](https://www.rfc-editor.org/rfc/rfc7517#appendix-C), the JWE that encrypts the Appendix C.1 key
  with `PBES2-HS256+A128KW`: `rfc7517-appendix-c.json`.
- [RFC 7519 §3.1](https://www.rfc-editor.org/rfc/rfc7519#section-3.1): `rfc7519-section-3.1.json`.
- [RFC 7520 §3](https://www.rfc-editor.org/rfc/rfc7520#section-3), its example keys: `rfc7520-section-3.1.json`,
  `rfc7520-section-3.2.json`, `rfc7520-section-3.3.json`, `rfc7520-section-3.4.json`, `rfc7520-section-3.5.json` and
  `rfc7520-section-3.6.json`.
- [RFC 7520 §4](https://www.rfc-editor.org/rfc/rfc7520#section-4): `rfc7520-section-4.1.json`,
  `rfc7520-section-4.2.json`, `rfc7520-section-4.3.json`, `rfc7520-section-4.4.json`, `rfc7520-section-4.5.json`,
  `rfc7520-section-4.6.json`, `rfc7520-section-4.7.json` and `rfc7520-section-4.8.json`.
- [RFC 7520 §5](https://www.rfc-editor.org/rfc/rfc7520#section-5): `rfc7520-section-5.2.json`,
  `rfc7520-section-5.3.json`, `rfc7520-section-5.4.json`, `rfc7520-section-5.5.json`, `rfc7520-section-5.6.json`,
  `rfc7520-section-5.7.json`, `rfc7520-section-5.8.json`, `rfc7520-section-5.9.json`, `rfc7520-section-5.10.json`,
  `rfc7520-section-5.11.json`, `rfc7520-section-5.12.json` and `rfc7520-section-5.13.json`.
- [RFC 7638 §3.1](https://www.rfc-editor.org/rfc/rfc7638#section-3.1): `rfc7638-section-3.1.json`.

## Skipped

- RFC 7515 Appendix A.5 and RFC 7519 §6.1, the unsecured JWS and JWT: their `alg` is `none`, which the packages don't
  implement ([ADR-1282](../../../docs/decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)).
- RFC 7516 Appendix A.2 and RFC 7520 §5.1, the JWEs whose key is encrypted with `RSA1_5`, which the packages don't
  implement ([ADR-1282](../../../docs/decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)).
  The first recipient of RFC 7516 Appendix A.4 and of RFC 7520 §5.13 uses it too, so those examples list only their
  other recipients' keys.
- RFC 7519 Appendix A, the encrypted and the nested JWT: both encrypt with `RSA1_5`, which the packages don't implement
  ([ADR-1282](../../../docs/decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)).
