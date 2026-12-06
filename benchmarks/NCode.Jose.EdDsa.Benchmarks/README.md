<!-- template:package-header -->
# NCode.Jose.EdDsa.Benchmarks

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fbenchmarks%2FNCode.Jose.EdDsa.Benchmarks%2FNCode.Jose.EdDsa.Benchmarks.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.EdDsa.Benchmarks#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Benchmarks of `NCode.Jose.EdDsa`'s field, scalar and group arithmetic, its EdDSA signatures and its X25519 and X448
key agreement. The build compiles them and nothing runs them
([ADR-1556](../../docs/decisions/1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).
Run them in Release from the repository root:

```shell
dotnet run --configuration Release --project benchmarks/NCode.Jose.EdDsa.Benchmarks -- --filter '*'
```
