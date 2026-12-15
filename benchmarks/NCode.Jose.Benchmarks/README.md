# NCode.Jose.Benchmarks

Benchmarks of `NCode.Jose`'s public signing, verification, encryption and decryption, `NCode.Jwt`'s JWT validation,
`NCode.Cose`'s `COSE_Mac0` authentication and verification and `NCode.Cwt`'s CWT validation with no telemetry
listener, and of one operation's recording through its metrics
([ADR-1639](../../docs/decisions/1639-telemetry-with-no-listener-costs-one-check-and-allocates-nothing-and-a-benchmark-of-the-public-operations-shows-it.md)).
The build compiles them and nothing runs them
([ADR-1556](../../docs/decisions/1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).
Run them in Release from the repository root:

```shell
dotnet run --configuration Release --project benchmarks/NCode.Jose.Benchmarks -- --filter '*'
```
