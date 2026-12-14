<!-- template:package-header -->
# NCode.Jose.Analyzers

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fanalyzers%2FNCode.Jose.Analyzers%2FNCode.Jose.Analyzers.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Analyzers#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The repository's own Roslyn analyzers. Every project of NCode.Jose but this one and its tests loads them at build time,
and no package ships them
([ADR-1549](../../docs/decisions/1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)):

- `NCJ0001` fails the build on a field an auto-property could replace.
- `NCJ0002` fails the build on an own async method that returns `Task` where `ValueTask` fits, and `NCJ0003` on one
  that doesn't take a `CancellationToken` last.
- `NCJ0006` fails the build on a call, an await or an object creation nested in another call's arguments, in
  production code only.
- `NCJ0007` fails the build on a `using` without `await`, or a `Dispose()` call, on a value whose type implements
  `IAsyncDisposable`, in tests only
  ([ADR-1678](../../docs/decisions/1678-a-test-disposes-an-asynchronously-disposable-value-with-await-using-which-an-analyzer-rule-enforces.md)).

Their tests are in `tests/NCode.Jose.Analyzers.Tests`.
