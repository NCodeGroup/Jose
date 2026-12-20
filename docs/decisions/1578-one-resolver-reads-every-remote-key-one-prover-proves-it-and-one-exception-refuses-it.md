# 1578. One resolver reads every remote key, one prover proves it, and one exception refuses it

- **Status:** Moved to [NCodeGroup/Secrets ADR-1578](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md)
- **Date:** 2026-12-06
- **Deciders:** NCode Group

## Context

A key management service holds a remote key's private half. The key model reaches it through `IRemoteKeyProvider`
([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)) and
holds it as a remote RSA or ECC key
([ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)).
These forces shape how a host gets such a key:

- **Four paths read a key, and each takes the same steps.** A host reads a remote key when it creates one, binds one
  an operator names, reads a stored one and loads a configured one. Each read finds the descriptor, the provider and
  the row without a call to the service, reads the public half, checks it against the row and creates the key.
- **A host proves a key before it trusts it.** A key that a host binds or loads can be one that does not sign or
  decrypt with the private half of the public key the service returns, and only a call to the service shows it.
- **A caller answers a refusal apart from a failure.** A request the product refuses is the caller's to correct, such
  as with a `400`, while an outage of the service or missing credentials is a failure the caller can retry.

This record holds decisions 1 to 3 of
[NCodeGroup/identity ADR-1479](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1479-a-protocol-clients-and-a-bffs-keys-can-be-held-in-a-key-management-service.md),
and the read and proof of a key in decisions 7 and 8 of
[NCodeGroup/identity ADR-1476](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1476-the-management-api-creates-a-tenants-remote-key-and-binds-one-only-after-proving-it.md),
for the product's code, read at `v0.8.1` on 2026-12-06.

## Decision

**`IRemoteKeyResolver` is the one path that resolves, reads and creates a remote key, `IRemoteKeyProver` the one proof
that a remote key holds its private half, and `RemoteKeyRefusedException` the one signal by which either refuses a
request; a failure of the service is never that exception.**

1. **One resolver.** `IRemoteKeyResolver` (`NCode.Jose.Secrets.Abstractions`, namespace
   `NCode.Jose.Secrets.RemoteKeys`), with `DefaultRemoteKeyResolver` in `NCode.Jose.Secrets` registered by
   `AddSecretsLibrary` with `TryAddSingleton`, has three members. `Resolve(RemoteKeyAlgorithmSelector)` finds, without
   calling the service, the descriptor of the selector's secret type, which must be an
   `IRemoteSecretKeyTypeDescriptor`, the registered provider and its row of any kind, and returns
   `RemoteKeyResolution { Provider, Algorithm }`, whose `Bind(keyId)` gives the key's `RemoteKeyBinding`.
   `ReadKeyAsync(RemoteKeyBinding, KeyMetadata, CancellationToken)` reads the key's `SubjectPublicKeyInfo` with
   `GetPublicKeyAsync`, which checks the key against the row (ADR-1568 decision 1), and calls `CreateKey`.
   `CreateKey(RemoteKeyBinding, KeyMetadata, ReadOnlySpan<byte>)` creates the key through the descriptor's
   `CreateRemoteKey` and gives it the row's `use` and `alg` (ADR-1575 decisions 2 and 3). Every caller that creates,
   binds, reads or loads a remote key goes through the resolver, so one path resolves and reads a remote key.
2. **One refusal signal.** `RemoteKeyRefusedException` (sealed, `NCode.Jose.Secrets.Abstractions`, namespace
   `NCode.Jose.Secrets.RemoteKeys`), whose `Message` is the reason, is what the resolver and the prover throw for a
   request they refuse: a secret type that no service can hold, a provider that is not registered or has no such row,
   a public half that cannot be read or is not a key of the row's type, size and curve, and a key that fails its
   proof. A failure of the service or its client is never this exception, and the `ArgumentException`,
   `CryptographicException` and `IOException` that a provider throws from `GetPublicKeyAsync` (ADR-1568 decision 10)
   propagate unwrapped.
3. **One proof.** `IRemoteKeyProver` (`NCode.Jose.Abstractions`, namespace `NCode.Jose`), with
   `DefaultRemoteKeyProver` in `NCode.Jose` registered by `AddJoseLibrary` with `TryAddSingleton`, has
   `ProveAsync(SecretKey, CancellationToken)`. The key must be an `IRemoteSecretKey`, or it throws
   `ArgumentException`. The row's `alg` selects the proof of ADR-1575 decision 6: a signature algorithm signs 32
   random bytes through the service and verifies the signature with the public half, and a key-management algorithm
   decrypts 32 random bytes encrypted to the public half as a compact JWE with `A256GCM`. A proof that fails, with a
   `JoseException`, a `CryptographicException` or a payload that differs, and an `alg` that is no registered signature
   or key-management algorithm throw `RemoteKeyRefusedException`; any other exception propagates.

## Options considered

- **Each caller resolving and reading a remote key itself.** Rejected: the copies drift, and a check one copy misses
  reads a key the others refuse.
- **Wrapping every failure in `RemoteKeyRefusedException`.** Rejected: an outage or missing credentials would read as
  the operator's mistake, and a caller could not retry it.
- **A resolver that also proves.** Rejected: a proof costs a service call that a stored key's read does not need, and
  it needs the JOSE algorithms of `NCode.Jose`, which the key model does not reference.
- **One resolver, one prover and one refusal exception (chosen).**

## Consequences

- A stored, configured or created remote key is read the same way, and a key one path refuses every path refuses.
- A caller maps `RemoteKeyRefusedException` to a refusal, such as a `400`, and every other exception to a failure of
  the service.
- A proof costs one service call, and the host chooses when to prove.
- Smell: code that creates a remote key from `GetPublicKeyAsync` without the resolver, or that throws
  `RemoteKeyRefusedException` for a failure of the service.

## References

- [NCodeGroup/identity ADR-1479](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1479-a-protocol-clients-and-a-bffs-keys-can-be-held-in-a-key-management-service.md)
  — decisions 1 to 3, split from it
- [NCodeGroup/identity ADR-1476](https://github.com/NCodeGroup/identity/blob/v0.8.1/docs/decisions/1476-the-management-api-creates-a-tenants-remote-key-and-binds-one-only-after-proving-it.md)
  — the read and proof of a key in decisions 7 and 8, split from it
- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md) — the
  provider contract, which the resolver reads through
- [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  A remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally
  — the remote key types and the proof
- `src/NCode.Jose.Secrets/RemoteKeys/DefaultRemoteKeyResolver.cs` — the resolver
- `src/NCode.Jose/DefaultRemoteKeyProver.cs` — the prover
- `src/NCode.Jose.Secrets.Abstractions/RemoteKeys/RemoteKeyRefusedException.cs` — the refusal
- [#52](https://github.com/NCodeGroup/Jose/issues/52) (this decision)
