# 1705. Ed448 multiplies the base point through a precomputed table and verifies in variable time over public values

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** NCode Group
- **Amends:** 1390, 1704

## Context

[ADR-1390](1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md)
decision 2 makes the arithmetic of `NCode.Jose.EdDsa` constant-time, and
[ADR-1704](1704-ed25519-multiplies-the-base-point-through-a-precomputed-table-and-verifies-in-variable-time-over-public-values.md)
holds that rule to arithmetic over a secret for Ed25519: the base point's multiplication reads a precomputed table in
constant time, verification over public values runs in variable time, field inversion takes an addition chain and
scalar reduction is Barrett reduction. ADR-1704 decides Ed25519 alone, and leaves Ed448 on the double-and-add-always
ladder; issue [#443](https://github.com/NCodeGroup/Jose/issues/443) asks for the same design for Ed448.

An Ed448 signature, over the curve edwards448 that RFC 8032 §5.2 defines, multiplies the base point `B` by the clamped
private scalar `s` and by the nonce `r`, and a verification multiplies `B` by the signature's `S` and the public key `A`
by `k = SHAKE256(dom4(0, "") || R || A || M, 114) mod L`. These multiplications are most of the cost of each: the
constant-time ladder, `Ge448.ScalarMult`, runs 456 doublings and 456 additions for each multiplication whatever the
scalar. Each point's encoding inverts a field element, raising it to `p - 2`, each decoding takes a square root, raising
it to `(p + 1) / 4`, and the nonce and `k` are each a 114-byte hash reduced modulo `L`.

RFC 8032 §8.1 asks for side-channel silence where it protects the private key, as ADR-1704 quotes it. Ed448 signing
reads two secret scalars, `s` and `r`; verification reads none, since `A`, `R` and `S` come from the public key and the
signature, and `k` is a hash of them and the message. Ed448's group differs from Ed25519's in its shape: its curve has
`a = 1`, its field's prime is `p = 2^448 - 2^224 - 1`, and its scalars are 57 bytes whose last byte is zero once
clamped or reduced modulo `L`, which is below `2^446`.

## Decision

Ed448 takes the design ADR-1704 gives Ed25519: multiplication by a secret scalar stays constant-time, the base point's
through a precomputed table, and verification, which reads only public values, runs in variable time.

1. **The base point's multiplication reads a precomputed table in constant time.** `Ge448.ScalarMultBase`, which
   derives a public key and multiplies `B` by `s` and `r`, recodes the scalar without a branch into 113 signed radix-16
   digits, the first 112 in `[-8, 8]` and the last 0 or 1, and adds one table entry for each digit: the table holds
   `(j + 1) * 256^i * B` for each row `i` from 0 to 56 and each `j` from 0 to 7, computed from `B` once, when the type
   loads. Digits `2i` and `2i + 1` both read row `i`: the sum of the odd digits' entries is doubled four times, which
   multiplies it by 16, and then the even digits' entries are added, so a multiplication takes 113 additions and 4
   doublings. Each entry is chosen by masked selects over its whole row and negated by a masked select, so neither the
   branches nor the memory accesses depend on the scalar, and the digits are zeroed after use. The scalar's last byte
   is zero, as it is for a clamped scalar and for one reduced modulo `L`. The entries are points in extended
   coordinates: `Ge448.Add`'s formula for `a = 1` has no sum-and-difference form like the one Ed25519's cached points
   hold, so a cached form would save only the multiplication by `d`, one of ten.
2. **Verification runs a variable-time double-scalar multiplication.** `Ge448.DoubleScalarMultVartime` computes
   `[k](-A) + [S]B` from the width-5 non-adjacent forms of `k` and `S`, 457 digits each, adding the precomputed odd
   multiples `P, 3P, ..., 15P` of `-A`, computed for each verification, and of `B`, computed once, and `Ed448.Verify`
   compares the result's encoding with `R` through `CryptographicOperations.FixedTimeEquals`. Its branches and memory
   accesses depend on `k` and `S` alone.
3. **Field inversion and the square root take a fixed addition chain.** `Fe448.Invert` raises a value to
   `p - 2 = (2^223 - 1) * 2^225 + (2^222 - 1) * 2^2 + 1` with 447 squarings and 13 multiplications, and `Fe448.Sqrt`
   to `(p + 1) / 4 = (2^224 - 1) * 2^222` with 445 squarings and 12 multiplications, both through `a^(2^223 - 1)`: the
   schedule depends only on the exponent, so both stay constant-time with respect to the value. X448, which inverts
   once for each key agreement, takes the same chain.
4. **Scalar reduction modulo `L` is Barrett reduction in constant time.** `Sc448.Reduce`, which reduces the 114-byte
   hashes that give the nonce `r` and `k`, and `Sc448.MulAdd`, which computes `S = (k * s + r) mod L` from the private
   scalar and the nonce, reduce a value below `2^913` by Barrett reduction over 64-bit limbs, Algorithm 14.42 of the
   *Handbook of Applied Cryptography*: the quotient estimate from `floor(2^960 / L)` is at most one below the true
   quotient, so one conditional subtraction of `L` by a masked select finishes it. Every loop runs a fixed number of
   times, so neither the branches nor the memory accesses depend on the value, and the limbs of each intermediate value
   are zeroed after use. Tests prove both equal to `System.Numerics.BigInteger` arithmetic over random values and over
   the edge values around `L`, its multiples and the largest value each accepts.
5. **The constant-time ladder is the reference.** `Ge448.ScalarMult`, the double-and-add-always ladder with masked
   selects, multiplies any point by any scalar, and tests prove the table's products and the variable-time sum equal to
   it, besides the test vectors of RFC 8032 §7.4, which the tests check for key derivation, signing and verification,
   and the differential tests against the test-only oracle of ADR-1390 decision 10.

With this record, ADR-1390 decision 2 holds for Ed448 as ADR-1704 states it for Ed25519: arithmetic over a secret value
is constant-time, and there speed yields to constant time and to the test vectors, while arithmetic over public values
alone, which Ed448 verification's is, may run in variable time. This record amends ADR-1704's consequence that Ed448
keeps the ladder.

## Options considered

- **The ladder for Ed448.** Rejected: each multiplication costs 456 doublings and 456 additions whatever the scalar, and
  verification gains nothing from constant time, since it reads no secret.
- **Cached points in the table, as Ed25519's.** Rejected: for `a = 1` the cached form saves one multiplication of the
  ten in each addition, at the cost of a second point type and its conversions.
- **A constant-time double-scalar multiplication for verification.** Rejected: it costs a masked lookup for every digit
  of both scalars and protects no secret.
- **A table written into the source.** Rejected: 456 entries of four field elements of eight limbs each is 14 592
  constants a review can't check by eye; computing them from `B` when the type loads derives every entry from the
  specification's base point, once per process.
- **The chosen design:** a constant-time table for the base point, a variable-time double-scalar multiplication for
  verification, an addition chain for inversion and the square root, and Barrett reduction for scalars, as ADR-1704
  gives Ed25519.

## Consequences

- `EdDsaSignatureBenchmarks` measures `SignEd448` at about 480 µs and `VerifyEd448` at about 920 µs, and
  `Sc448Benchmarks` measures `Reduce` at about 280 ns and `MulAdd` at about 390 ns, on a four-core Linux container with
  BenchmarkDotNet's short job (2026-12-18); a short job's error is wide, so these are estimates. The pull request that
  builds this record quotes the benchmark tables, as
  [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md) decision 5 asks.
- `Fe448.SqrNMul`, `Ge448.AddBaseDigits` and `Ge448.AddNafDigit` are kept out of line, as their Ed25519 counterparts
  are: inlining each one's field multiplications into its caller makes that caller so large that the JIT compiles it
  into markedly slower code. That shape, chosen for speed alone, rests on
  [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)
  decision 5, which lets a hot-path primitive trade readability for speed that a benchmark justifies, and the
  benchmarks that justify it are in `benchmarks/NCode.Jose.EdDsa.Benchmarks`, which the build compiles and nothing runs
  ([ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).
- A verification's time varies with `k` and `S`, which reveals nothing that the signature, the public key and the hash
  of the message don't already hold.
- The table holds 456 points of 256 bytes each, about 114 KiB, computed once per process with 399 additions and 456
  doublings.
- Ed25519 and Ed448 follow one rule: each multiplies its base point through a constant-time table, verifies in variable
  time, inverts through an addition chain and reduces scalars by Barrett reduction.

## References

- [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032) §5.2, §7.4 and §8.1
- [ADR-1390](1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md),
  whose decision 2 this record amends
- [ADR-1704](1704-ed25519-multiplies-the-base-point-through-a-precomputed-table-and-verifies-in-variable-time-over-public-values.md),
  whose design this record gives Ed448 and whose consequence that Ed448 keeps the ladder it amends
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — decision 5, which lets a hot-path primitive trade readability for speed that a benchmark justifies, and
  [ADR-1556](1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)
- Issue [#443](https://github.com/NCodeGroup/Jose/issues/443)
- `Fe448`, `Ge448`, `Sc448` and `Ed448` in `NCode.Jose.EdDsa`, and `Ge448Benchmarks`, `Sc448Benchmarks` and
  `EdDsaSignatureBenchmarks` in `benchmarks/NCode.Jose.EdDsa.Benchmarks`
- Alfred J. Menezes, Paul C. van Oorschot and Scott A. Vanstone, *Handbook of Applied Cryptography*, CRC Press, 1996,
  Algorithm 14.42 (Barrett modular reduction)
