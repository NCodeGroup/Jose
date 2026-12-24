# 1628. A replay cache adds a key with an expiry only if it is absent, in one atomic call, and its in-memory default is bounded

- **Status:** Accepted (amended by 1716)
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 9449 §11.1: a server can store each proof's `jti` for the window in which it would be accepted, should refuse
unnecessarily large `jti` values or store only a hash, and may find a single-use check infeasible when several servers
behind one endpoint share no state. RFC 7523 §3: an authorization server MAY keep the used `jti` values for as long as
the JWT would be valid by its `exp`. RFC 7519 §4.1.7: a `jti` is a case-sensitive string.

Microsoft.IdentityModel's `ITokenReplayCache` has the synchronous `TryAdd` and `TryFind`
(`AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet` branch `dev`,
`src/Microsoft.IdentityModel.Tokens/ITokenReplayCache.cs`, read 2026-12-12). Duende IdentityServer's `IReplayCache` has
`AddAsync` and `ExistsAsync` (`DuendeSoftware/products` branch `main`,
`identity-server/src/IdentityServer/Services/IReplayCache.cs`, read 2026-12-12): a find then an add, so two concurrent
presentations can both find a key absent.

`IDistributedCache` has `Get`, `Set`, `Refresh` and `Remove`, and `IMemoryCache` has `TryGetValue`, `CreateEntry` and
`Remove`, neither an add-if-absent (`dotnet/runtime` branch `release/10.0`,
`src/libraries/Microsoft.Extensions.Caching.Abstractions/src/IDistributedCache.cs` and `IMemoryCache.cs`, read
2026-12-12). `Microsoft.Extensions.Caching.Memory` is not on the allowed list of `build/NCode.Jose.Boundary.targets`
([ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
decision 6). Redis's `SET` with `NX` and `PXAT` sets a key with an absolute expiry only when it is absent, in one O(1)
command (redis.io, SET command page, read 2026-12-12).

[project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md)
decision 1 classes a replay check as a correctness guard.

## Decision

**`IReplayCache` has one operation, `TryAddAsync`, which adds a key with an expiry only when no unexpired entry holds it
and answers whether it added it, atomically; `AddJoseLibrary` registers an in-memory default bounded to a number of
entries, and a distributed store is the host's own implementation.**

1. **Where.** `IReplayCache` is in `NCode.Jose.Abstractions`, namespace `NCode.Jose.Replay`, which `NCode.Jose` and
   `NCode.Jwt` both reference
   ([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
   decision 2), so a JWT and a DPoP proof share one registered cache.
2. **The operation.** `IReplayCache` has one member:

   ```csharp
   ValueTask<bool> TryAddAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
   ```

   It answers `true` when no unexpired entry held `key` and the cache recorded it until `expiresAt`, and `false` when an
   unexpired entry holds it, which it leaves as it is. Of concurrent calls with one key, at most one answers `true`.
   Keys are compared ordinally, and an entry whose `expiresAt` has passed counts as absent.
   [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md)
   builds the keys and expiries.
3. **No answer is no answer.** A cache that cannot answer throws, and never answers `true` or `false` for a key it could
   not check; the validation then fails closed with `replay_cache_unavailable`
   ([ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md)).
4. **The in-memory default.** `MemoryReplayCache` (internal, `NCode.Jose`), which `AddJoseLibrary` registers with
   `TryAddSingleton`, judges expiry by the registered `TimeProvider` and keeps its entries in process memory, so it
   serves one instance. It is named for how it works, as the first carve-out of
   [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md) says, since a
   host's own store is another variant.
5. **Its bound.** `MemoryReplayCacheOptions.MaxEntries` (`NCode.Jose.Abstractions`, namespace `NCode.Jose.Replay`),
   100,000 by default and at least 1, checked at start by a hand-written `IValidateOptions<MemoryReplayCacheOptions>`
   registered with `ValidateOnStart()`, as `JoseSerializerOptionsValidator`
   (`src/NCode.Jose/JoseSerializerOptionsValidator.cs`, `NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
   checks its options
   ([project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)). An
   add that finds the cache at its bound first removes every expired entry; if it is still at its bound, the add throws
   `InvalidOperationException` and records nothing. No unexpired entry is ever evicted.
6. **A distributed store is the host's.** A host of several instances implements `IReplayCache` over a store with an
   atomic add-if-absent, such as Redis's `SET` with `NX` and `PXAT`, and registers it
   ([ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)
   decision 7); no shipping package takes a store's client.

## Options considered

- **(a) A find and an add, as Duende's `IReplayCache` has.** Rejected: two presentations between the find and the add
  are both accepted.
- **(b) A synchronous `TryAdd`, as `ITokenReplayCache` has.** Rejected: a shared store is reached over the network, and
  the call would block a thread.
- **(c) `IDistributedCache`, or `MemoryCache` with a size limit.** Rejected: neither has an add-if-absent, and
  `Microsoft.Extensions.Caching.Memory` is not on the allowed list.
- **(d) Evicting the entry soonest to expire when the cache is full.** Rejected: an evicted unexpired entry lets its
  token be replayed, and whoever fills the cache chooses when.
- **(e) No bound.** Rejected: memory grows with every accepted token.
- **(f) One atomic add, a bounded in-memory default and the host's store.** Chosen.

## Consequences

- A host of one instance is protected without a store of its own; a host of several registers a shared store, or each
  instance accepts a token once.
- At 100,000 entries the default holds about 20 MB, an estimate at about 200 bytes per entry.
- A cache at its bound refuses every key it does not hold until an entry expires, and the validators fail that closed as
  `replay_cache_unavailable`
  ([ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md));
  only a token or proof that passed every other check takes an entry, and a host that expects more entries raises
  `MaxEntries`.
- Smell: a find followed by an add, an unexpired entry evicted, or a cache exception read as an absent key.

## References

- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the allowed package list
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — abstractions and implementation pairs
- [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md):
  The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can
  replace
  — the DPoP request validator
- [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md):
  A replay key is a hash of the issuer and jti, or of the key thumbprint and jti, kept until the token or proof is last
  accepted
  — replay keys and lifetimes
- [ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md):
  A replay cache that cannot answer fails the validation closed with the code replay_cache_unavailable, answered with
  503
  — a replay cache that cannot answer
- [project-template ADR-0105](project-template/0105-the-canonical-implementation-is-named-defaultfoo.md) — the name of
  a canonical implementation and its carve-outs
- [project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md) —
  configuration validated at startup
- [project-template ADR-0144](project-template/0144-correctness-guards-fail-closed-capacity-guards-fail-open.md) —
  correctness guards fail closed
- RFC 7519 (JWT) §4.1.7
- RFC 7523 §3
- RFC 9449 (DPoP) §11.1
- `AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet` branch `dev`,
  `src/Microsoft.IdentityModel.Tokens/ITokenReplayCache.cs`, read 2026-12-12
- `DuendeSoftware/products` branch `main`, `identity-server/src/IdentityServer/Services/IReplayCache.cs`, read
  2026-12-12
- `dotnet/runtime` branch `release/10.0`,
  `src/libraries/Microsoft.Extensions.Caching.Abstractions/src/IDistributedCache.cs` and `IMemoryCache.cs`, read
  2026-12-12
- redis.io, SET command page, read 2026-12-12
- `build/NCode.Jose.Boundary.targets` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- `src/NCode.Jose/JoseSerializerOptionsValidator.cs` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- [#129](https://github.com/NCodeGroup/Jose/issues/129) (this decision)
