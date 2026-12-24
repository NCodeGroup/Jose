# 1713. Random text comes from BinaryTextEncoding.CreateRandomString

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1567

## Context

ADR-1567 decision 9 rents every buffer that is filled at once through the helper for its source, with
`BufferFactory.RentRandom` for random bytes. Four members make random bytes only to publish them as base64url text:
`DefaultDPoPProofService` (a DPoP proof's `jti`), `MemoryDPoPNonceService` (a DPoP nonce), `DefaultSdJwtRandomSource`
(an SD-JWT disclosure's salt) and `TokenProfileClaims` (the `jti` a token builder writes when the caller sets none).
Renting, filling and encoding the bytes by hand repeats three statements at each of them. NCode.Buffers 5.10.0 holds
`BinaryTextEncoding.CreateRandomString(int byteCount, BinaryTextFormat format)`, which makes the random bytes in a
sensitive rental, zeroes it, and returns their text as a `string`.

## Decision

Random bytes that are used only as text come from `BinaryTextEncoding.CreateRandomString`, with
`BinaryTextFormat.Base64UrlStrict` where the text is base64url without padding; `BufferFactory.RentRandom` stays the
source of random bytes that are used as bytes. The method returns a `string`, which nothing zeroes, so it makes only
text that is not a secret, such as a nonce, a salt or an identifier that the token or proof carrying it publishes.

## Options considered

- **`CreateRandomString` (chosen).** One call per site, with no rental, fill or encoding of its own, and the random
  bytes are zeroed before the method returns.
- **`RentRandom` and `EncodeToString` at each site.** The same output, with three statements repeated at each site.

## Consequences

- Each of the four sites is one call, and its text has the same size and format.
- Random text that is itself a secret needs a form that never makes a `string`, such as
  `BinaryTextEncoding.CreateRandomSecret`.

## References

- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)
  decision 9, which this record amends.
- [#497](https://github.com/NCodeGroup/Jose/issues/497).
