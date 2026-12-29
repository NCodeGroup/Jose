# 1691. The algorithms page's tables are written by tests from the algorithms the packages register

- **Status:** Accepted (amended by 1734)
- **Date:** 2026-12-15
- **Deciders:** NCode Group

## Context

The documentation site's reference lists every algorithm the packages support: for JWS, for JWE key management,
content encryption and compression, for COSE and for SD-JWT, each with its identifier, the specification that defines
it, the package that registers it and the keys it accepts, with the algorithms that need a platform feature and those
the packages leave out on purpose. A list typed by hand drifts from the registrations with nothing failing, the problem
the API map avoids by being generated from the packages
([ADR-1570](1570-every-csharp-sample-in-the-readmes-and-on-the-site-is-a-compiled-test-and-the-api-map-is-generated-from-the-packages.md),
[ADR-1591](1591-the-api-map-takes-the-toolchains-schema-and-is-drawn-by-its-apimap-component.md)).

The algorithms are registered data, not types. `AddJoseLibrary()`, `AddEdDsa()` and `AddSecp256k1()` add JOSE
algorithms to `IAlgorithmCollectionProvider`; `AddCoseLibrary()` adds to `ICoseAlgorithmCatalog` each COSE descriptor
whose JOSE algorithm is registered; `AddSdJwt()` adds the hash algorithms of `ISdJwtDigestAlgorithmCatalog`. Two of
them depend on the platform: `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered only where `MLDsa.IsSupported` is
true
([ADR-1118](1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md)
decision 5), and `ES256K` only where the platform's ECDSA supports secp256k1
([ADR-1392](1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md)
decision 8). No registration names the specification that defines an algorithm.

The NCodeGroup/docs toolchain shows a Markdown table's rows one under another in a window narrower than 40rem, and
leaves a table that a site's own component draws as it is ([its CONTRACT.md](https://github.com/NCodeGroup/docs/blob/v0.29.0/CONTRACT.md),
section 7, read 2026-12-15).

## Decision

**The tables of `docs/site/reference/algorithms.mdx` are written by the tests in `tests/NCode.Jose.Site.Tests/Reference/`
from the algorithms the packages register, between comments that mark each table, and the page's prose is written by
hand.**

1. Each table sits between a `{/* begin-generated: <name> */}` comment and the `{/* end-generated */}` comment after
   it. `AlgorithmsPageTests` computes every table and compares the page with the page that holds them; with
   `NCODE_JOSE_UPDATE_ALGORITHMS` set to `1`, it writes the page instead. A region that no table fills, or a table
   without its region, fails it.
2. The rows come from service providers that register the packages as an application does: `NCode.Jose` alone, then
   with `NCode.Jose.EdDsa`, then with `NCode.Jose.Secp256k1` too, each with `NCode.Cose` and `NCode.Jwt.SdJwt`. An
   algorithm's package is the first whose composition registers it, and a key type that a later package adds to it,
   such as `OKP` for `ECDH-ES`, names that package. A key type is its JSON Web Key `kty`, with the curves or the sizes
   of the algorithm's `AlgorithmKeyType`. The descriptors of `CoseAlgorithms` that `AddCoseLibrary()` doesn't register
   have a table of their own.
3. Each algorithm's specification is a citation in the tests, by its identifier. A registered algorithm without one
   fails the page's test, and a citation of an algorithm that no composition registers fails a test of its own.
4. The algorithms that need a platform feature are found by their key types: an `AKP` key needs ML-DSA, and a key on
   secp256k1 needs that curve. The tests that compare every algorithm run only where the platform supports both, as
   CI's Ubuntu runner does, and are reported as skipped elsewhere, where the packages register fewer algorithms.
5. The algorithms the packages leave out on purpose are a list in the tests, each with why and the record that decides
   it, such as `none` and `RSA1_5`
   ([ADR-1282](1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md))
   and the COSE algorithms the COSE package doesn't implement, ECDH-ES and ECDH-SS, direct key with HKDF, AES-CCM,
   ChaCha20/Poly1305 and AES-MAC
   ([ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md)
   decision 10); a test fails when one of them is registered.

## Options considered

- A data file under `docs/site/_components/data/` drawn by a component of the site's own, as the toolchain draws the
  API map. Rejected: the toolchain stacks only Markdown tables on a narrow screen, so the component would lay out about
  eighty rows as cards, with styles of its own, for no gain over a table.
- The whole page written by a test. Rejected: its prose would be C# strings, and a change to a sentence a change to a
  test.
- A hand-written page that a test checks against the registrations. Rejected: every fact the test computes, each
  algorithm's package and key type, would still be typed, and kept in step, by hand.
- Generated tables in a hand-written page (chosen).

## Consequences

- A change that registers, removes or renames an algorithm, or changes its key types, fails `AlgorithmsPageTests` until
  the page is written again, on a platform that supports ML-DSA and secp256k1.
- A new algorithm needs its citation in `JoseAlgorithmSpecifications` or `CoseAlgorithmSpecifications` before the page
  can be written.
- A platform without ML-DSA or secp256k1, such as macOS, skips the comparison, and CI runs it.

## References

- `tests/NCode.Jose.Site.Tests/Reference/`, `docs/site/reference/algorithms.mdx`
- [ADR-1570](1570-every-csharp-sample-in-the-readmes-and-on-the-site-is-a-compiled-test-and-the-api-map-is-generated-from-the-packages.md):
  Every C# sample in the READMEs and on the site is a compiled test, and the API map is generated from the packages,
  and [ADR-1591](1591-the-api-map-takes-the-toolchains-schema-and-is-drawn-by-its-apimap-component.md): the
  generated API map.
- [ADR-1409](1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family over System.Formats.Cbor and the family's keys and algorithms
  — decision 10: the COSE algorithms the COSE package doesn't implement.
- Issue [#196](https://github.com/NCodeGroup/Jose/issues/196)
