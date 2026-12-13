<!-- template:package-header -->
# NCode.Jose.AotSmoke

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Ftests%2FNCode.Jose.AotSmoke%2FNCode.Jose.AotSmoke.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.AotSmoke#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The native AOT smoke application of the core packages
([ADR-1641](../../docs/decisions/1641-every-shipping-package-is-trim-and-aot-compatible-unless-its-readme-says-otherwise-and-json-type-information-comes-from-the-options-resolver.md)):
it round-trips a JWS, a JWE and a JWK Set with reflection-based JSON off. Nothing packs it. CI runs
`build/Test-AotSmoke.ps1`, which publishes it with `PublishAot`, every warning an error, and checks its exit code and
output; run it where the native toolchain is installed:

```shell
./build/Test-AotSmoke.ps1
```

Without the toolchain, `dotnet run --project tests/NCode.Jose.AotSmoke` runs the round trips on the JIT.
