# NCode.Jose.AotSmoke

The native AOT smoke application of NCode.Jose's packages
([ADR-1647](../../docs/decisions/1647-every-shipping-package-is-trim-and-aot-compatible-unless-its-readme-says-otherwise-and-json-type-information-comes-from-the-options-resolver.md)):
it round-trips a JWS, a JWE, a JWK Set, a JWT, a JWT access token, a JWT introspection response, an ID token, a client
assertion, a signed and encrypted request object, an authorization response, a security event token and a logout token
under their token profiles, an SD-JWT presentation, an SD-JWT VC whose issuer key comes from its `x5c` chain, a
COSE_Sign1 through a COSE_Key, a CWT, and a Token Status List in JWT and CWT form checked by the JWT validator, with
reflection-based JSON off, with the EdDSA and secp256k1 packages registered. Nothing packs it. CI runs
`build/Test-AotSmoke.ps1`, which publishes it with `PublishAot`, every warning an error, and checks its exit code and
output; run it where the native toolchain is installed:

```shell
./build/Test-AotSmoke.ps1
```

Without the toolchain, `dotnet run --project tests/NCode.Jose.AotSmoke` runs the round trips on the JIT.
