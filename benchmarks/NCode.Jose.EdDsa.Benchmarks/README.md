# NCode.Jose.EdDsa.Benchmarks

Benchmarks of `NCode.Jose.EdDsa`'s field, scalar and group arithmetic, its EdDSA signatures and its X25519 and X448
key agreement. The build compiles them and nothing runs them
([ADR-1556](../../docs/decisions/1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).
Run them in Release from the repository root:

```shell
dotnet run --configuration Release --project benchmarks/NCode.Jose.EdDsa.Benchmarks -- --filter '*'
```
