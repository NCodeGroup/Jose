# 1650. A status list has 1, 2, 4 or 8 bits per token, decompresses only up to a stated limit, requires exp and reads ttl as a cache hint

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

Draft 21 of the Token Status List
([ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md)):

- §4.1 to §4.3: `bits` of 1, 2, 4 or 8 per token, packed from the least significant bit; `lst`, the array compressed
  with DEFLATE in the ZLIB format at the highest level; and an optional `aggregation_uri`.
- §5.1 and §5.2: `sub` (the list's URI), `iat` and `status_list` are required; `exp` and `ttl`, the seconds a consumer
  may cache the token, are recommended; `iss` is optional.
- §7: a status is one value from 0 to 255: 0x00 `VALID`, 0x01 `INVALID` and 0x02 `SUSPENDED` are registered, 0x03
  and 0x0C to 0x0F are application-specific, and the rest are reserved.
- §8.3 step 6: an index outside the list refuses the referenced token. §11.1 names a misread bit or byte index as a
  risk and asks for the test vectors. §11.5 has clients bound `exp` and `ttl`. §13.4 sets no limit on a list's size.

A compressed list can inflate far. A JWE payload decompresses only up to 1 048 576 bytes by default (ADR-1611), the
cap of a fetched document (ADR-1615) and of a COSE message. A JWT or CWT requires `exp` unless the caller turns it
off or caps the lifetime (ADR-1410 decision 6). The CWT validator requires an `iss` among the caller's issuers
(ADR-1410 decision 3), and keys resolve by issuer (ADR-1618 decision 6). Whole numbers and encodings a remote party
sends are read strictly (ADR-1563, ADR-1567).

## Decision

**A status list has 1, 2, 4 or 8 bits per referenced token, packed from the least significant bit, is compressed with
ZLIB at the smallest size and decompressed only up to `MaxDecompressedSizeBytes`, 1 048 576 by default; its token
requires `iss`, `sub`, `iat` and `status_list`, and `exp` unless the caller turns it off; its `ttl` is a cache hint
the reader returns and never enforces; and the library names the statuses `VALID`, `INVALID` and `SUSPENDED`.**

1. **Bits.** `bits` is 1, 2, 4 or 8, and any other value is refused when written and when read, with
   `invalid_status_list`. The status of index `i` takes `bits` bits from bit `(i * bits) % 8` of byte
   `(i * bits) / 8`, counted from the least significant bit; a list of `n` tokens is `ceil(n * bits / 8)` bytes, 0
   (`VALID`) where unset. The builder refuses a status that doesn't fit in `bits`.
2. **Compression.** ZLIB (RFC 1950) over DEFLATE (RFC 1951), through `ZLibStream` at `CompressionLevel.SmallestSize`,
   the highest level §4.1 asks for. In a JWT, `lst` is base64url without padding, decoded strictly; in a CWT, a byte
   string. `aggregation_uri` is never written and is ignored when read.
3. **The limit.** Decompression writes at most `MaxDecompressedSizeBytes` bytes, a member of the read's parameters,
   1 048 576 by default, room for 8 388 608 one-bit statuses, the same default as ADR-1611 and ADR-1615. It stops at
   the first byte past the limit with `status_list_too_large`, and data that isn't valid ZLIB is
   `invalid_status_list`. A limit below 1 is refused before the token is read. The limit is the caller's, per read,
   because the issuer of each list sets its size.
4. **The index.** `idx` is a non-negative whole number, read strictly; a status asked for at an index whose bits lie
   past the decompressed list is `status_index_out_of_range`.
5. **The statuses.** `TokenStatuses` names `Valid` (0x00), `Invalid` (0x01) and `Suspended` (0x02), the values §7
   registers. A status is returned as the byte it is, so 0x03, 0x0C to 0x0F and any later registration reach the
   caller, and the vocabulary stays open (ADR-1554). Which statuses let a token pass is ADR-1651's.
6. **The token's claims.** The builder writes `iss`, `sub`, `iat` (the current time when none is given), `exp`, `ttl`
   and `status_list`, and refuses an `exp` that isn't after `iat` and a `ttl` that isn't a positive whole number of
   seconds. A read requires `iss`, `sub`, `iat` and `status_list`, and judges `exp` by the lifetime rule of ADR-1410
   decision 6, which the JWT validator shares: required unless the caller turns `RequireExpirationTime` off or caps
   the token's age with `MaxLifetime`. Requiring `iss` is stricter than §5.1, because keys resolve by issuer and the
   CWT validator requires one.
7. **`ttl`.** A read takes `ttl` as a positive whole number of seconds, else `invalid_claim`, and returns it with
   `iat` and `exp`. It never shortens or lengthens the token's validity: it tells a caching resolver to keep the
   token no longer than `ttl` after it fetched it, nor past `exp` (§13.7), within bounds the host sets (§11.5).

## Options considered

- **(a) Any `bits` from 1 to 8.** Rejected: §4.1 allows four values, so that each status lies within one byte.
- **(b) No decompression limit, or the host-wide JWE limit.** Rejected: an unbounded inflate is a decompression bomb;
  `JoseSerializerOptions` is in `NCode.Jose`, which the CWT form doesn't reference; and how large a list may be is
  the caller's policy for each issuer.
- **(c) `exp` optional, as §5.1 allows.** Rejected: a signed list without `exp` verifies forever, so anyone who kept
  an old copy can replay it and show a revoked token as valid; a caller who accepts such lists says so and caps
  their age.
- **(d) `ttl` enforced by the read.** Rejected: `ttl` counts from the time the list was fetched (§13.7), which only
  the resolver knows.
- **(e) The statuses as a closed enum.** Rejected: §7 leaves values to applications and to later registrations.
- **(f) The four sizes, a stated limit, a required `exp` and `ttl` as a hint.** Chosen: the format as the draft
  defines it, with each input bounded before it costs memory.

## Consequences

- #148 tests each bit size against the test vectors of draft 21 Appendix C and a list that inflates past the limit.
- A status list token without `iss`, which §5.1 permits, is refused, so an issuer that leaves it out publishes lists
  this library can't read.
- Smell: a status read outside `TokenStatusList`, a decompression without the limit, or a `ttl` that changes whether
  a token is valid.

## References

- [draft-ietf-oauth-status-list-21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html), read on
  2026-12-13; [RFC 1950](https://datatracker.ietf.org/doc/html/rfc1950) and
  [RFC 1951](https://datatracker.ietf.org/doc/html/rfc1951)
- [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md): A CWT
  is validated fail-closed, and its claims are read only after its COSE layer verifies
  — the lifetime rule and the issuers of a CWT
- [ADR-1611](1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md):
  A JWE payload decompresses only up to a configured limit, and a failed decompression is an error of its own
  — the JWE decompression limit
- [ADR-1618](1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md):
  Provider metadata comes from the issuer's well-known address and is used only when its issuer equals the one requested
  — keys by issuer
- [#146](https://github.com/NCodeGroup/Jose/issues/146) (this decision)
