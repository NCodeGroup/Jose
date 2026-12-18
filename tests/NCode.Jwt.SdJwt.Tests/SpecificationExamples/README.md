# Specification Examples

The examples RFC 9901 publishes, which the tests in this folder check the NCode.Jwt.SdJwt package against. Each `.json`
file holds one example, which `SpecificationExample` reads, and the build copies this folder beside the test assembly.
The data files follow the layout of the core tests' examples, in `tests/NCode.Jose.Tests/SpecificationExamples`.

A data file is named for its specification and section and holds one JSON object: `specification` and `section` name
its source; `keys` lists its keys, each the JWK the specification publishes or the name of the data file whose keys
the example uses; `claims` is the JWT Claims Set its issuer starts from; `disclosablePaths` lists the JSON Pointers of
the claims the example's text makes selectively disclosable, in the order the issuer reaches them; `payload` is the
payload of its issuer-signed JWT; `disclosures` lists its disclosures in the order the specification gives them, each
with its `digest`, its encoded `disclosure` and its `contents`, the JSON array it encodes; `sdJwt` is the SD-JWT its
issuer gives; `presentation` is the presentation its holder sends; `keyBinding` is the payload of that presentation's
Key Binding JWT; and `processedPayload` is the claims the specification says a verifier has once it has verified the
presentation. Each value is copied without the line breaks the specification adds for display (RFC 9901 §5), and each
character outside ASCII is written as a `\uXXXX` escape, which parses to the published character and which no editor
can normalize. Section 5.2 gives its Key Binding JWT's payload, and Appendix A.4's `keyBinding` is the payload its Key
Binding JWT carries.

Each published disclosure parses to the salt, claim name and value of its contents, and each published digest is the
digest of its disclosure. Section 4.2.6 gives its disclosures by their contents and digests alone, in the compact JSON
the package writes, so a disclosure created from each has the published digest.

Each example that publishes an issuance is issued again from its claims, with its published salts, which the issuer
draws through its random source in the order the specification lists the disclosures. The issued disclosures carry the
published contents, and the issued payload is the published one. The specification's encoder writes a space after
each separator of a disclosure's JSON, where the package writes compact JSON, so the issued digests differ from the
published ones: the tests compare a payload, and a disclosed value that carries digests, with each digest written as
the salt of the disclosure it names. Appendix A.1 adds decoy digests, which hash random values no test can fix, so its
issuance adds none and the comparison leaves the published ones out. ES256 signatures are randomized, so the issuer
signs with a key of its own.

Each published SD-JWT verifies with the issuer key of Appendix A.5 and resolves every published disclosure. Each
published presentation verifies to its processed payload, with its Key Binding JWT checked against the audience and
nonce it carries, with the clock at the moment it was issued, and fails once a disclosure its `sd_hash` covers is
left out. The holder's private key is not published, so no test signs a Key Binding JWT again.

`SpecVectors`, in `tests/NCode.Jwt.SdJwt.Tests/SpecVectors.cs`, keeps three of these disclosures and their digests as
C# constants, which the parser and digest tests use: the fuzz harness in `tests/NCode.Jose.Fuzz` seeds its `sdjwt`
target with each disclosure of `SpecVectors.cs`
([ADR-1692](../../../docs/decisions/1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)
decision 4). A test checks that each is published in these data files with its digest.

## Sources

- [RFC 9901 §4.2.1](https://www.rfc-editor.org/rfc/rfc9901#section-4.2.1): `rfc9901-section-4.2.1.json`, its
  disclosure with the digest §4.2.3 gives, and the three other encodings of the same claim it gives.
- [RFC 9901 §4.2.2](https://www.rfc-editor.org/rfc/rfc9901#section-4.2.2): `rfc9901-section-4.2.2.json`, its
  disclosure with the digest §4.2.4.2 gives.
- [RFC 9901 §4.2.6](https://www.rfc-editor.org/rfc/rfc9901#section-4.2.6): `rfc9901-section-4.2.6.json`, the
  disclosures of the three elements of the `nationalities` array.
- [RFC 9901 §5](https://www.rfc-editor.org/rfc/rfc9901#section-5): `rfc9901-section-5.json`, the issuance of §5.1 and
  the presentation of §5.2.
- [RFC 9901 §6](https://www.rfc-editor.org/rfc/rfc9901#section-6), each over the claims §6 gives:
  `rfc9901-section-6.1.json`; `rfc9901-section-6.2.json` and `rfc9901-section-6.2-country.json`, the second payload of
  §6.2, which discloses `country` permanently; and `rfc9901-section-6.3.json`.
- [RFC 9901 Appendix A](https://www.rfc-editor.org/rfc/rfc9901#appendix-A): `rfc9901-appendix-a.1.json`,
  `rfc9901-appendix-a.2.json` and `rfc9901-appendix-a.4.json`, and `rfc9901-appendix-a.5.json`, the issuer's key.

## Skipped

- Section 4.2.6's disclosure of the whole `nationalities` claim: the specification gives its contents and its digest,
  `5G1srw3RG5W4pVTwSsYxeOWosRBbzd18ZoWKkC-hBL4`, but not its encoded form, and the digest of neither the compact JSON
  of its contents nor that JSON with a space after each separator is the published one, so no test can know the bytes
  it hashes. The section's payloads go with it; the first also lacks the comma after its first array element.
- Sections 8.2 and 8.3, the JWS JSON Serialization, which RFC 9901 makes optional: the package reads and writes the
  combined format over compact JWS alone
  ([ADR-1405](../../../docs/decisions/1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md)).
- Appendix A.3, an SD-JWT VC, whose format
  [ADR-1648](../../../docs/decisions/1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md)
  governs and these examples leave out.
