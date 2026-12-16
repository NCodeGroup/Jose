<!-- template:package-header -->
# NCode.Jose

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose%2FNCode.Jose.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

JSON Object Signing and Encryption (JOSE) of the NCode.Jose product, with post-quantum ML-DSA signatures built in: JWS
signing and JWE encryption in the compact serialization, with detached JWS payloads, over the family's secret keys, with
the RFC 7518 algorithms and ML-DSA: ML-DSA, RSA, ECDSA and HMAC signatures; RSA-OAEP, AES key wrap, AES-GCM key wrap,
direct, ECDH-ES and PBES2 key management; AES-CBC-HMAC and AES-GCM content encryption; and DEFLATE compression. It also
creates and validates DPoP proofs, validates the DPoP proof of a request a server receives with the nonce, binding and
replay checks, and registers a bounded in-memory replay cache and DPoP nonce service.

**Post-quantum signatures.** `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (FIPS 204, RFC 9964) sign and verify with an AKP
key, an `AkpSecretKey`, over the .NET `MLDsa` type, with no extra package and no extra call. `ML-DSA-87` is the
signature parameter set NSA's CNSA 2.0 names. The three are registered wherever the platform supports ML-DSA, as
`MLDsa.IsSupported` reports (OpenSSL 3.5 or later, or a recent Windows 11), so a host never offers an algorithm it can't
run. JWE key management is classical: ML-KEM isn't implemented.

Algorithms are registered data: each declares the key types and curves it serves, and a package adds one by registering
it, as the opt-in EdDSA and secp256k1 packages do.

## Registration

`builder.AddJoseLibrary()` extends the `IServiceBuilder<SecretsLibrary>` that `services.AddSecretsLibrary()` returns,
registers the JOSE serializer, encoder, credentials and default algorithms, and returns `IServiceBuilder<JoseLibrary>`,
which `AddJwtLibrary()`, `AddCoseLibrary()` and the opt-in algorithm packages extend. It also registers the JSON Web Key
projections of the RSA, elliptic-curve, AKP and symmetric key types. When the host starts, it fails if a registered key
type that exports public keys and that a registered algorithm accepts has no projection; a key type no algorithm
accepts, such as NCode.Secrets' ML-KEM, SLH-DSA and composite ML-DSA keys, needs none.

<!-- snippet: JoseRegistration -->
```cs
services.AddSecretsLibrary().AddJoseLibrary();
```
<!-- endSnippet -->

### Configuring the options

`AddJoseLibrary` takes a callback for the `JoseSerializerOptions`, and `ConfigureReplayCache` and `ConfigureDPoPNonces`
on the builder it returns configure the in-memory replay cache and the DPoP nonce service, so a host states its
settings in one chain. Each is validated when the host starts.

<!-- snippet: JoseConfiguration -->
```cs
services
    .AddSecretsLibrary()
    .AddJoseLibrary(options => options.MaxDecompressedSizeBytes = 65_536)
    .ConfigureReplayCache(options => options.MaxEntries = 10_000)
    .ConfigureDPoPNonces(options => options.RotationPeriod = TimeSpan.FromMinutes(2));
```
<!-- endSnippet -->

It is the same as the low-level setup, which stays available and which a host that binds the options from
configuration, such as with `services.AddOptions<JoseSerializerOptions>().BindConfiguration("Jose")`, still uses:

<!-- snippet: JoseLowLevelConfiguration -->
```cs
services.AddSecretsLibrary().AddJoseLibrary();
services.Configure<JoseSerializerOptions>(options =>
    options.MaxDecompressedSizeBytes = 65_536
);
services.Configure<MemoryReplayCacheOptions>(options => options.MaxEntries = 10_000);
services.Configure<DPoPNonceOptions>(options =>
    options.RotationPeriod = TimeSpan.FromMinutes(2)
);
```
<!-- endSnippet -->

## Trimming and Native AOT

The package is trim and native AOT compatible, as is each of NCode.Jose's other library packages.
`JoseSerializerOptions.JsonSerializerOptions` reads and writes the JSON types of JOSE headers and payloads, such as
strings, numbers, `Dictionary<string, object>` and `JsonElement`, from source-generated metadata, never by reflection.
For a payload or claim value of another type, such as a class of your own, an array of numbers or a
`Dictionary<string, string>`, add a resolver that supplies it, such as your `JsonSerializerContext`:
`services.Configure<JoseSerializerOptions>(options => options.JsonSerializerOptions.TypeInfoResolverChain.Add(MyJsonContext.Default))`,
or pass options whose `TypeInfoResolver` supplies it; an application that doesn't trim may add a
`DefaultJsonTypeInfoResolver`. Options without a `TypeInfoResolver` throw `InvalidOperationException`, and a type no
resolver supplies `NotSupportedException`.

## Related Packages

- `NCode.Jose.Abstractions` holds the contracts this package implements.
- `NCode.Jose.EdDsa` and `NCode.Jose.Secp256k1` add opt-in algorithms, and `NCode.Jwt` builds JSON Web Tokens on this
  package.
- `NCode.Secrets`, from [NCodeGroup/Secrets](https://github.com/NCodeGroup/Secrets), holds the secret keys that sign and
  encrypt.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1389](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md):
  one algorithm name serves every key type and curve it declares.
- [ADR-1392](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md):
  ECDSA and EdDSA algorithms are fully specified and bound to their curve.
- [ADR-1118](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md):
  ML-DSA post-quantum signatures ship in the core libraries.
- [ADR-1580](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md):
  DPoP proofs are created and validated by one JOSE service, and their stateful checks stay with the caller.
- [ADR-1627](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md):
  the DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can
  replace.
- [ADR-1647](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1647-every-shipping-package-is-trim-and-aot-compatible-unless-its-readme-says-otherwise-and-json-type-information-comes-from-the-options-resolver.md):
  every shipping package is trim and AOT compatible unless its readme says otherwise, and JSON type information comes
  from the options' resolver.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
