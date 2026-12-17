# NCode.Jose.Benchmarks

Benchmarks of the product's hot paths through its public API, each class `[MemoryDiagnoser]`, so each table
reports allocations:

- `JwsBenchmarks`: JWS signing and verification with `HS256`, `RS256`, `ES256`, `Ed25519` and, where the
  platform supports it, `ML-DSA-65`.
- `JweBenchmarks`: JWE encryption and decryption with `A256GCM` under `RSA-OAEP-256` and `A256GCMKW`.
- `JwtBenchmarks`: `ES256` JWT issuance, and validation with a held key, a cached remote key set and one fetched
  again on every lookup.
- `SdJwtBenchmarks`: `ES256` SD-JWT issuance, a presentation with key binding, and its verification.
- `CoseBenchmarks`: `ES256` `COSE_Sign1` signing and verification.
- `JwkSetBenchmarks`: the parse of a JWK Set of an RSA, an EC and an OKP public key.
- `AsymmetricKeyBenchmarks`: the parts of one `RS256`, `ES256` and, where the platform supports it, `ML-DSA-65`
  signature: the signature algorithm's signing and verification, the export of the private and of the public key
  into a new platform object, and the platform's signing and verification with an object held across operations.
- `TelemetryBenchmarks` and `JoseMetricsBenchmarks`: the public operations with no telemetry listener, and one
  operation's recording through its metrics
  ([ADR-1639](../../docs/decisions/1639-telemetry-with-no-listener-costs-one-check-and-allocates-nothing-and-a-benchmark-of-the-public-operations-shows-it.md)).

The build compiles them and nothing runs them
([ADR-1556](../../docs/decisions/1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).
Run them in Release from the repository root; without a `--filter`, the project runs every benchmark:

```shell
dotnet run --configuration Release --project benchmarks/NCode.Jose.Benchmarks
```

Add `-- --filter '*JwsBenchmarks*'` to run one class, or `-- --job Dry` to run each benchmark once.

## Where an Asymmetric Signature's Time Goes

Each RSA, EC and ML-DSA operation exports its key into a new platform object, an `RSA`, an `ECDsa` or an `MLDsa`,
and disposes it when the operation ends: NCode.Secrets keeps a private key encrypted in memory between operations
([ADR-1540](../../docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)),
and its keys hold no platform object. On Windows, that export costs more than the platform's signing with an RSA
or EC private key, and more than its verification with an EC public key: compare the `ExportPrivateKey` and
`ExportPublicKey` rows of `AsymmetricKeyBenchmarks` in [BASELINE.md](BASELINE.md) with its `SignWithHeldKey` and
`VerifyWithHeldKey` rows. An ECDSA algorithm reads a key's curve from the platform object on that key's first
operation only. An `Ed25519` key holds no platform object: its time is the managed arithmetic of
`NCode.Jose.EdDsa`, which `benchmarks/NCode.Jose.EdDsa.Benchmarks` measures.

## Baseline

[BASELINE.md](BASELINE.md) holds one run's results of every benchmark, with the machine, the runtime and the job,
from `dotnet run --configuration Release --project benchmarks/NCode.Jose.Benchmarks -- --job short`. Compare
another run with it only from the same machine and job. To measure again, run that command on an idle machine and
rewrite each class's section, and the list at the top, from the `results/*-report-github.md` files the run writes.
