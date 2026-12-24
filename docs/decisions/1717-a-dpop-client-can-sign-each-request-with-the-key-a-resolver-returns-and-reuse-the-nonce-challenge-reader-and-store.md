# 1717. A DPoP client can sign each request with the key a resolver returns, and reuse the nonce challenge reader and store

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1633

## Context

ADR-1633 adds DPoP proofs to `HttpClient` requests with a handler that signs every request with the one key it is
registered with, and keeps the nonce reader, the `use_dpop_nonce` challenge reader and the nonce store internal. A
client that holds a key for each tenant or each session, such as a backend for a frontend, can't name the key a
request is signed with, and a client that sends proofs without the handler writes the RFC 9449 nonce handling again.

## Decision

**`AddDPoPProofs` takes a resolver that returns the credentials for each request, and the protocol and nonce types
the handler uses are public.**

1. **The resolver.** `AddDPoPProofs(jose, signingCredentialsResolver)` takes a
   `Func<IServiceProvider, HttpRequestMessage, CancellationToken, ValueTask<JoseSigningCredentials>>`. The handler
   calls it once for each request it sends and signs the retry for a nonce with the same credentials, so a request
   and its retry carry one key. The overload that takes one set of credentials is a resolver that returns them.
2. **Protocol.** `NCode.Jose.DPoP.Http.Protocol` holds `DPoPHttpNames`, the header, scheme and error names;
   `DPoPNonceHeader`, which reads and checks a `DPoP-Nonce`; and `UseNonceChallenge`, which reads a `use_dpop_nonce`
   error from a `WWW-Authenticate` challenge or a JSON error body, and `IsUseNonceAsync`, which reads either.
3. **Nonces.** `NCode.Jose.DPoP.Http.Nonces` holds `DPoPNonceKey`, a client name and a request's origin, and
   `DPoPNonceStore`, the bounded store of the latest nonce for each key. `SetNonce` throws `ArgumentException` for a
   value that isn't a nonce, so the store never holds a value a proof can't carry.

## Options considered

- **A resolver and public helpers (chosen).** One handler serves every key, and a client without the handler reads
  nonces the same way.
- **A handler registered per key.** A client builds an `HttpClient` for each tenant or session.
- **Keep the helpers internal.** A client that signs proofs itself writes its own reader and store.

## Consequences

- A resolver runs on every request, so it caches what it looks up.
- The protocol and nonce types are public API, and a change to them is a breaking change.

## References

- [ADR-1633](1633-dpop-proofs-are-added-to-httpclient-requests-by-a-handler-of-the-opt-in-package-ncode-jose-dpop-http-which-retries-once-for-a-nonce.md),
  which this record amends.
- RFC 9449 §4.1, §7.1, §8 and §9; RFC 6454 §4; RFC 6749 §5.2.
- [#513](https://github.com/NCodeGroup/Jose/issues/513).
