# 1695. A PBES2 algorithm writes OWASP's iteration count for its hash by default and refuses a count below 1000 or above twice it

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** NCode Group

## Context

PBES2 (RFC 7518 §4.8) derives a JWE's key encryption key from a password with PBKDF2, for as many iterations as the
JWE's `p2c` header names. The count does two jobs. For the sender it is the work factor that protects the password:
anyone who holds the JWE can test guesses offline at one derivation each, so a low count makes a weak password cheap to
find. For the recipient it is work the token's author chooses: a recipient that derives a key for any count a header
names runs as long as that author wants (draft-ietf-oauth-rfc8725bis-10 §2.10). RFC 7518 §4.8.1.2 recommends at least
1000 iterations and sets no maximum.

Published guidance gives both numbers. The OWASP Password Storage Cheat Sheet (OWASP/CheatSheetSeries, branch
`master`, read 2026-12-15) gives PBKDF2's work factor for each hash: "PBKDF2-HMAC-SHA256: 600,000 iterations
(recommended)" and "PBKDF2-HMAC-SHA512: 220,000 iterations". It gives none for SHA-384, which is SHA-512's compression
function with other initial values and a truncated output, so it costs what SHA-512 costs.
draft-ietf-oauth-rfc8725bis-10 (August 2026, read 2026-12-15) §3.13 recommends an upper limit on the count a recipient
accepts and, after citing OWASP's 600,000 iterations for HMAC-SHA-256, says: "Rejecting inputs with a p2c (PBES2
Count) value larger than twice that figure is RECOMMENDED, unless threat analysis on the recipient side results in
accepting a larger number of iterations."

Other libraries bound the count lower. The `jose` package for Node.js (v6.3.1, `src/lib/key_management.ts`, read
2026-12-15) writes 2048 iterations by default and refuses a `p2c` above its `maxPBES2Count` option, 10 000 by default.
jose-jwt for .NET (the version `Directory.Packages.props` pins, `jose-jwt/JWTSettings.cs`, read 2026-12-15), which
this repository's tests use as a reference implementation, writes 8192 and refuses more than 310 000, 250 000 and
120 000 iterations for `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW` and `PBES2-HS512+A256KW`.

The salt is the other input a header names. RFC 7518 §4.8.1.1 builds PBKDF2's salt from the `alg` value and the salt
input that `p2s` carries, requires a salt input of 8 or more octets, generated randomly for each encryption, and sets
no maximum. NIST SP 800-132 (December 2010, read 2026-12-15) §5.1 asks that the randomly generated part of a salt be at
least 128 bits. RFC 7520 §5.3's PBES2 example carries a salt input of 16 octets, the `jose` package writes 16 octets
and refuses fewer than 8, and jose-jwt writes 12, read from a JWE it encrypts on 2026-12-15.

## Decision

**Each PBES2 algorithm writes OWASP's iteration count for its hash when the header it encrypts with names no `p2c`,
and refuses a `p2c` below 1000 or above twice that count before it derives any key, when it encrypts and when it
decrypts. It writes a random salt input of 16 octets, and accepts one of 8 to 64 octets. No option changes the counts
or the salt sizes.**

1. **The default is OWASP's count for the hash.** `PBES2-HS256+A128KW` writes 600 000 iterations, and
   `PBES2-HS384+A192KW` and `PBES2-HS512+A256KW` write 220 000, SHA-384 taking SHA-512's count since it runs at
   SHA-512's cost. `DefaultAlgorithmDataSource` gives each algorithm its count.
2. **The maximum is twice the default**: 1 200 000 for `PBES2-HS256+A128KW`, and 440 000 for the other two. The draft
   gives its figure for HMAC-SHA-256, and this record applies the same ratio to the count for each hash.
   `Pbes2KeyManagementAlgorithm` computes the maximum from the default, so the ratio is stated once.
3. **The minimum is RFC 7518's 1000**, for every algorithm.
4. **Both directions check the bounds before any derivation.** Encrypting with a header whose `p2c` is outside them, or
   isn't an integer, throws a `JoseException` that says which, so the serializer writes no token it would refuse and
   never puts the default in place of a count the caller named. Decrypting a JWE whose `p2c` is outside them fails as a
   tampered JWE does
   ([ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md)),
   with no key exported and no PBKDF2 run.
5. **No option changes them.** A sender whose recipient accepts fewer iterations names a `p2c` of at least 1000 in its
   header. A recipient can't raise the maximum, and one that decrypts no password-based JWE leaves the PBES2 algorithms
   out of `ValidKeyManagementAlgorithms`
   ([ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md))
   or names them in `JoseSerializerOptions.DisabledAlgorithms`.
6. **A change of OWASP's counts takes a record that supersedes this one**, which changes each default, and with it
   each maximum.
7. **The salt input is 16 random octets, and a JWE's may be 8 to 64.** Encrypting writes a `p2s` of 16 octets from
   the platform's random number generator, the 128 bits NIST asks for. Decrypting accepts a `p2s` that decodes to at
   least the 8 octets RFC 7518 requires and at most 64, and refuses one outside them before any key is derived, as
   decision 4 refuses a `p2c`. RFC 7518 sets no maximum: 64 octets is four times the most that any implementation
   this record names writes, and the bound keeps the salt that a JWE's author makes its recipient build small. The
   salt is public in its token, so it is a plain buffer
   ([ADR-1693](1693-keys-plaintext-and-payloads-are-held-in-sensitive-rentals-or-zeroed-stack-buffers-nonces-and-salts-are-public-and-a-decryption-can-write-to-the-callers-buffer.md)
   decision 1).

## Options considered

- **(a) jose-jwt's counts: a default of 8192 for every algorithm and maximums of 310 000, 250 000 and 120 000.**
  Rejected: 8192 iterations is a small fraction of OWASP's work factor, so a token encrypted with the default protects
  its password weakly, and the maximums follow no rule a reader can apply to a hash.
- **(b) A lower maximum, such as the `jose` package's 10 000.** Rejected: it refuses tokens encrypted at OWASP's work
  factor, this record's default included.
- **(c) A maximum a host configures.** Rejected: raising it weakens the bound past what the draft recommends, which no
  setting of the product may do, and lowering it refuses tokens encrypted at OWASP's work factor; the sender names the
  count, so the recipient has nothing to set.
- **(d) A default below OWASP's count, to suit recipients with lower maximums.** Rejected: the default is the sender's
  protection of its password, and a sender that knows its recipient's limit names a `p2c` for it.
- **(e) A maximum given to each algorithm beside its default.** Rejected: the ratio between them would be stated three
  times, once in each registration.
- **(f) OWASP's count as the default, twice it as the maximum, RFC 7518's minimum, and no option.** Chosen.
- **(g) A salt input of 12 octets, written and the only size accepted, as jose-jwt writes.** Rejected: 12 octets is
  less than NIST's 128 bits, and a recipient that accepts one size refuses JWEs that RFC 7518 allows, RFC 7520 §5.3's
  example and the `jose` package's among them.
- **(h) Any salt input of 8 octets or more.** Rejected: a JWE's author would choose how large a salt its recipient
  builds, the one input of a PBES2 header that nothing would bound.
- **(i) A 16-octet salt input written, and 8 to 64 octets accepted.** Chosen.

## Consequences

- Each derivation costs its sender or its recipient the count's work. Measured on an Intel Core i7-10700K at 3.8 GHz
  under Windows 11 Pro with the SDK that `global.json` selects, `Rfc2898DeriveBytes.Pbkdf2` takes about 0.25 s for
  600 000 iterations of HMAC-SHA-256 and about 0.45 s to 0.55 s for 1 200 000, and about 0.15 s for 220 000
  iterations of HMAC-SHA-384 or HMAC-SHA-512 and about 0.3 s to 0.35 s for 440 000 (medians of five runs,
  2026-12-15).
- A JWE in the JSON serialization costs its recipient one derivation, of up to the maximum, for each of its recipients
  that names a PBES2 algorithm the caller's key fits, so what one token can demand grows with its recipients.
- A recipient with a lower maximum refuses a token encrypted with the default count, such as one with the `jose`
  package's default of 10 000, or jose-jwt's 310 000 for `PBES2-HS256+A128KW` and 120 000 for `PBES2-HS512+A256KW`:
  its sender names a `p2c` of at least 1000 that the recipient accepts.
- A JWE whose salt input is 8 to 64 octets decrypts, RFC 7520 §5.3's example among them, which the tests decrypt, and
  one whose salt input is longer is refused, though RFC 7518 allows it.
- Smell: a PBES2 iteration count or salt input size in code that no record states, or an option that changes the
  bounds.

## References

- `src/NCode.Jose/Algorithms/KeyManagement/Pbes2KeyManagementAlgorithm.cs`,
  `src/NCode.Jose/Algorithms/DefaultAlgorithmDataSource.cs`
- [RFC 7518 §4.8](https://datatracker.ietf.org/doc/html/rfc7518#section-4.8) (PBES2, `p2s` in §4.8.1.1 and `p2c` in
  §4.8.1.2)
- [NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final) §5.1 (the salt's randomly generated part)
- [RFC 7520 §5.3](https://datatracker.ietf.org/doc/html/rfc7520#section-5.3) (a PBES2 example with a 16-octet salt
  input)
- [draft-ietf-oauth-rfc8725bis-10](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc8725bis-10) §2.10 and
  §3.13 (the cost of a large `p2c`, and its limit)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2)
  (PBKDF2's work factors)
- [ADR-1154](1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md):
  JWTs are validated only as signed tokens, by requirements and handlers under the caller's stated policy
  — the JWT validator's allow-lists
- [ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md):
  The JOSE library implements neither none nor RSA1_5, and a failed JWE decryption reveals no cause
  — a failed JWE decryption reveals no cause
- [#197](https://github.com/NCodeGroup/Jose/issues/197) — the security considerations guide, whose statements led to
  this decision
