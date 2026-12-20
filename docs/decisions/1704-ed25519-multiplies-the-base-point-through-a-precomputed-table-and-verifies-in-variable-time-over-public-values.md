# 1704. Ed25519 multiplies the base point through a precomputed table and verifies in variable time over public values

- **Status:** Accepted (amended by 1705)
- **Date:** 2026-12-18
- **Deciders:** NCode Group
- **Amends:** 1390

## Context

[ADR-1390](1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md)
decision 2 makes the arithmetic of `NCode.Jose.EdDsa` constant-time: scalar multiplication is double-and-add-always with
masked selects, and speed yields to constant time and to the test vectors. An Ed25519 signature multiplies the base
point `B` by the clamped private scalar `s` and by the nonce `r`, and a verification multiplies `B` by the signature's
`S` and the public key `A` by `k = SHA-512(R || A || M) mod L`. These multiplications are most of the cost of each: the
constant-time ladder, `Ge25519.ScalarMult`, runs 256 doublings and 256 additions for each multiplication whatever the
scalar. Each point's encoding inverts a field element, raising it to `p - 2`, each decoding raises one to `(p - 5) / 8`
for its square root, and the nonce and `k` are each a 64-byte hash reduced modulo `L`.

RFC 8032 §8.1 asks for side-channel silence where it protects the private key: "For implementations performing
signatures, secrecy of the private key is fundamental. It is possible to protect against some side-channel attacks by
ensuring that the implementation executes exactly the same sequence of instructions and performs exactly the same
memory accesses, for any value of the private key" (RFC 8032, January 2017, read 2026-12-18). Signing reads two secret
scalars, `s` and `r`. Verification reads none: `A`, `R` and `S` come from the public key and the signature, and `k` is a
hash of them and the message, which anyone holding the message computes.

The base point never changes, so its multiples can be computed once, and a lookup that reads a whole row of a table
with masked selects keeps the memory accesses independent of the secret digit. A sum of two multiplications over
public scalars, `[k](-A) + [S]B`, shares its doublings between both and adds only the non-zero digits of each scalar's
non-adjacent form.

## Decision

Multiplication by a secret scalar stays constant-time, the base point's through a precomputed table, and Ed25519
verification, which reads only public values, runs in variable time.

1. **The base point's multiplication reads a precomputed table in constant time.** `Ge25519.ScalarMultBase`, which
   derives a public key and multiplies `B` by `s` and `r`, recodes the scalar without a branch into 64 signed radix-16
   digits in `[-8, 8]` and adds one table entry for each digit: the table holds `(j + 1) * 256^i * B` for each row `i`
   from 0 to 31 and each `j` from 0 to 7, computed from `B` once, when the type loads. Digits `2i` and `2i + 1` both
   read row `i`: the sum of the odd digits' entries is doubled four times, which multiplies it by 16, and then the even
   digits' entries are added, so a multiplication takes 64 additions and 4 doublings. Each entry is chosen by masked
   selects over its whole row and negated by a masked select, so neither the branches nor the memory accesses depend on
   the scalar, and the digits are zeroed after use. The scalar's top bit is clear, as it is for a clamped scalar and for
   one reduced modulo `L`.
2. **Verification runs a variable-time double-scalar multiplication.** `Ge25519.DoubleScalarMultVartime` computes
   `[k](-A) + [S]B` from the width-5 non-adjacent forms of `k` and `S`, adding the precomputed odd multiples
   `P, 3P, ..., 15P` of `-A`, computed for each verification, and of `B`, computed once, and `Ed25519.Verify` compares
   the result's encoding with `R` through `CryptographicOperations.FixedTimeEquals`. Its branches and memory accesses
   depend on `k` and `S` alone.
3. **Field inversion and the square root's power take a fixed addition chain.** `Fe25519.Invert` and
   `Fe25519.PowPMinus5Div8` raise a value to `p - 2` and to `(p - 5) / 8` through `a^(2^250 - 1)`, with 254 and 251
   squarings and 11 multiplications: the schedule depends only on the exponent, so both stay constant-time with respect
   to the value.
4. **The constant-time ladder is the reference.** `Ge25519.ScalarMult`, the double-and-add-always ladder with masked
   selects, multiplies any point by any scalar, and tests prove the table's products and the variable-time sum equal to
   it, besides the RFC 8037 examples and the differential tests against the test-only oracle of ADR-1390 decision 10.
5. **Scalar reduction modulo `L` is Barrett reduction in constant time.** `Sc25519.Reduce`, which reduces the hashes
   that give the nonce `r` and `k`, and `Sc25519.MulAdd`, which computes `S = (k * s + r) mod L` from the private
   scalar and the nonce, reduce a 512-bit value by Barrett reduction over 64-bit limbs, Algorithm 14.42 of the
   *Handbook of Applied Cryptography*: the quotient estimate from `floor(2^512 / L)` is at most one below the true
   quotient, so one conditional subtraction of `L` by a masked select finishes it. Every loop runs a fixed number of
   times, so neither the branches nor the memory accesses depend on the value, and the limbs of each intermediate value
   are zeroed after use. Tests prove both equal to `System.Numerics.BigInteger` arithmetic over random values and over
   the edge values around `L`, its multiples and the largest 64-byte value.

With this record, ADR-1390 decision 2 holds for arithmetic over a secret value: that arithmetic is constant-time, and
there speed yields to constant time and to the test vectors. Arithmetic over public values alone, which Ed25519
verification's is, may run in variable time.

## Options considered

- **The ladder everywhere.** Rejected: each multiplication costs 256 doublings and 256 additions whatever the scalar,
  and verification gains nothing from constant time, since it reads no secret.
- **A constant-time double-scalar multiplication for verification.** Rejected: it costs a masked lookup for every digit
  of both scalars and protects no secret.
- **A table written into the source.** Rejected: 256 entries of four field elements of five limbs each is 5120 constants
  a review can't check by eye; computing them from `B` when the type loads derives every entry from the specification's
  base point, once per process.
- **Batch verification.** Rejected: RFC 8032 §8.2 notes that verifying several signatures at once needs random numbers,
  and a JOSE verifier checks one signature at a time.
- **A bit-serial scalar reduction.** Rejected: shifting in one bit of the 512-bit value at a time, with a conditional
  subtraction of `L` after each, takes 512 rounds, where Barrett reduction takes two multi-limb multiplications and one
  conditional subtraction.
- **The chosen design:** a constant-time table for the base point, a variable-time double-scalar multiplication for
  verification, an addition chain for inversion, and Barrett reduction for scalars.

## Consequences

- `EdDsaSignatureBenchmarks` measures `SignEd25519` at about 70 µs and `VerifyEd25519` at about 170 µs, and
  `Sc25519Benchmarks` measures `Reduce` at about 110 ns and `MulAdd` at about 160 ns, on a four-core Linux container
  with BenchmarkDotNet's short job (2026-12-18); a short job's error is wide, so these are estimates. An optimization's
  before and after tables belong in its pull request, as
  [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) decision 5 asks.
- `Fe25519.SqrNMul`, `Ge25519.AddBaseDigits` and `Ge25519.AddNafDigit` are kept out of line: inlining each one's field
  multiplications into its caller makes that caller so large that the JIT compiles it into markedly slower code. That
  shape, chosen for speed alone, rests on
  [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)
  decision 5, which lets a hot-path primitive trade readability for speed that a benchmark justifies, and the
  benchmarks that justify it are in `benchmarks/NCode.Jose.EdDsa.Benchmarks`, which the build compiles and nothing runs
  ([ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).
- A verification's time varies with `k` and `S`, which reveals nothing that the signature, the public key and the hash
  of the message don't already hold.
- The table holds 256 cached points of 160 bytes each, about 40 KiB, computed once per process with 256 additions and
  256 doublings.
- `Ge448` and Ed448 keep the double-and-add-always ladder for signing and verifying; this record decides Ed25519 alone.

## References

- [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032) §5.1, §8.1 and §8.2
- [ADR-1390](1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md),
  whose decision 2 this record amends
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — decision 5, which lets a hot-path primitive trade readability for speed that a benchmark justifies, and
  [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)
- Issue [#423](https://github.com/NCodeGroup/Jose/issues/423)
- `Fe25519`, `Ge25519`, `Ge25519Cached`, `Sc25519` and `Ed25519` in `NCode.Jose.EdDsa`, and `Ge25519Benchmarks`,
  `Sc25519Benchmarks` and `EdDsaSignatureBenchmarks` in `benchmarks/NCode.Jose.EdDsa.Benchmarks`
- Alfred J. Menezes, Paul C. van Oorschot and Scott A. Vanstone, *Handbook of Applied Cryptography*, CRC Press, 1996,
  Algorithm 14.42 (Barrett modular reduction)
