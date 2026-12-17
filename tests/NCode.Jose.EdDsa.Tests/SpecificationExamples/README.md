# Specification Examples

The examples RFC 8037 publishes, which the tests in this folder check the NCode.Jose.EdDsa package against. Each `.json`
file holds one example, which `SpecificationExample` reads, and the build copies this folder beside the test assembly.
The data files follow the layout of the core tests' examples, in `tests/NCode.Jose.Tests/SpecificationExamples`, and
`SpecificationExample` here is a copy of the members of that folder's reader these tests call, which creates `OKP` keys
in place of the core key types.

A data file is named for its specification and section and holds one JSON object: `specification` and `section` name
its source; `keys` lists its keys, each the JWK the specification publishes or the name of the data file whose keys
the example uses; `payload` is its payload, base64url-encoded; `compact` is the JWS Compact Serialization the
specification gives; and `thumbprint` is the JWK SHA-256 Thumbprint the specification gives for its key. Each value is
copied without the line breaks the specification adds for display.

A key agreement example holds `ephemeralSecret`, the sender's ephemeral private key, base64url-encoded; `header`, the
JWE Protected Header the specification gives as an example, as a JSON object whose `epk` is the ephemeral public key;
and `sharedSecret`, the shared secret `Z` both parties compute, base64url-encoded. RFC 8037 Appendices A.6 and A.7
publish only the recipient's public key, and say their examples take their material from the test vectors of RFC 7748:
the recipient's `d` is the private key RFC 7748 §6.1 and §6.2 give for Bob, whose public key is the one the appendix
publishes, and the ephemeral secret is the private key they give for Alice.

A data file that gives no serialization is a key example, whose keys are checked on their own. A public key, one
without a `d` member, parses as a JSON Web Key and, with the other keys of its example, as a JWK Set, that write its
published members back, and imported into the key model through the `OKP` projection, it exports them again. A private
key, one with a `d` member, is refused as a JSON Web Key, which holds only public members
([ADR-1573](../../../docs/decisions/1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)),
and created in the key model from its `d`, it exports its published public key members. The published thumbprint is
computed again from its key.

The JWS of Appendix A.4 verifies with its private key, and Appendix A.5, which validates the same JWS, verifies it with
the public key of Appendix A.2; each fails once its payload is altered. Appendix A.5 ends with the message as
`Example of Ed25519 Signing`, with a capital S, while the payload its JWS carries is `Example of Ed25519 signing`, as
Appendix A.4 gives it, which its data file holds. Ed25519 is deterministic, so signing the published JWS Signing Input
with the private key produces the published signature.

The examples of `ECDH-ES` publish no ciphertext, and the sender's half of the agreement draws its ephemeral key itself,
so no test encrypts or decrypts a JWE. The published ephemeral secret has the published ephemeral public key; the
ephemeral secret agreed with the recipient's published public key, and the recipient's private key agreed with the
published ephemeral public key, both produce the published shared secret; and the key management algorithm the
published header names accepts the recipient's key.

## Sources

- [RFC 8037 Appendix A](https://www.rfc-editor.org/rfc/rfc8037#appendix-A): `rfc8037-appendix-a.1.json`,
  `rfc8037-appendix-a.2.json`, `rfc8037-appendix-a.3.json`, `rfc8037-appendix-a.4.json`, `rfc8037-appendix-a.5.json`,
  `rfc8037-appendix-a.6.json` and `rfc8037-appendix-a.7.json`.
- [RFC 7748 §6](https://www.rfc-editor.org/rfc/rfc7748#section-6), the recipients' private keys and the ephemeral
  secrets that RFC 8037 Appendices A.6 and A.7 reuse: the `d` of the key in `rfc8037-appendix-a.6.json` and
  `rfc8037-appendix-a.7.json`.

## Skipped

None: the package implements Ed25519, X25519 and X448, the curves of every RFC 8037 Appendix A example
([ADR-1390](../../../docs/decisions/1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md)).
RFC 8037 Appendix A gives no Ed448 signature.
