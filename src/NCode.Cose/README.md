<!-- template:package-header -->
# NCode.Cose

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Cose%2FNCode.Cose.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Cose#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Opt-in CBOR Object Signing and Encryption (COSE, RFC 9052 / 9053) for NCode.Jose over `System.Formats.Cbor`:
`COSE_Sign1`, `COSE_Sign`, `COSE_Mac0`, `COSE_Mac`, `COSE_Encrypt0` and `COSE_Encrypt` with the family's JOSE algorithms
and secret keys, AES-CCM and ChaCha20/Poly1305 among them, ECDH-ES and ECDH-SS with HKDF recipients of `COSE_Encrypt`
and `COSE_Mac`, direct or with AES key wrap, public `COSE_Key` and `COSE_KeySet` conversion, and symmetric `COSE_Key`
reading with the key's Base IV. Its signatures include post-quantum ML-DSA (`ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`,
FIPS 204, RFC 9964) with `AKP` keys, wherever the platform supports ML-DSA.

A signer carries its key's X.509 certificate chain in the `x5chain` header parameter (RFC 9360), and a verifier that
sets an `X509ChainPolicy` builds that chain to its own trust anchors, through any certificates of `x5bag` too, without
downloading a certificate and checking revocation only once the chain has built, and verifies with the certificate's
key, or with that of the bag's certificate `x5t` names when there is no chain; an untrusted or revoked chain, a
certificate outside its validity, a key that doesn't suit the algorithm or whose key usage doesn't allow signatures, and
an `x5t` that doesn't match each fail with a code of their own, and `x5u` is never fetched.

A second party countersigns a message's body, a `COSE_Sign` signature or another countersignature with RFC 9338's
version 2 countersignatures, full or abbreviated, without changing the message, and a verifier checks each
countersignature against the layer it sits in and learns which failed; `CoseOptions.MaxCountersignatures` bounds how
many a message may carry. A full countersignature also travels alone, in the standalone form under CBOR tag 19, which a
verifier checks against the layer it names and a holder attaches to the message.

## Registration

`builder.AddCoseLibrary()`, or `builder.AddCoseLibrary(options => …)` to configure `CoseOptions`, extends the
`IServiceBuilder<JoseLibrary>` that `AddJoseLibrary()` returns. It registers `ICoseSerializer`, `ICoseKeyConverter` and
the default COSE algorithms, key types and curves with their catalogs, validates the options when the host starts, and
returns `IServiceBuilder<CoseLibrary>`. `AddCoseAlgorithm(…)` on that builder registers a further algorithm.

## Related Packages

- `NCode.Cose.Abstractions` holds the contracts this package implements.
- `NCode.Cwt` builds CBOR Web Tokens on it, and `NCode.Jose` supplies the algorithms and keys.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1409](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family over System.Formats.Cbor and the family's keys and algorithms.
- [ADR-1654](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md):
  a COSE signer's x5chain supplies its key only once the caller's X509ChainPolicy builds it to the caller's own trust
  anchors.
- [ADR-1655](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1655-a-cose-countersignature-is-rfc-9338s-version-2-written-into-an-encoded-message-and-verified-one-by-one-against-the-layer-it-counters.md):
  a COSE countersignature is RFC 9338's version 2, written into an encoded message and verified one by one against
  the layer it counters.
- [ADR-1670](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1670-a-standalone-cose-countersignature-carries-tag-19-and-a-cwt-is-countersigned-and-its-countersignatures-required-through-ncode-cwt.md):
  a standalone COSE countersignature carries tag 19, and a CWT is countersigned and its countersignatures required
  through NCode.Cwt.
- [ADR-1735](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1735-cose-ecdh-es-derives-its-content-key-with-hkdf-over-the-registered-key-agreements.md):
  COSE ECDH-ES derives its content key with HKDF over the registered key agreements.
- [ADR-1742](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1742-cose-ecdh-ss-names-its-senders-static-key-and-a-cose-mac-takes-ecdh-recipients.md):
  COSE ECDH-SS names its sender's static key, and a COSE_Mac takes ECDH recipients.
- [ADR-1743](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1743-cose-ecdh-with-aes-key-wrap-is-a-recipient-of-cose-encrypt-and-cose-mac-beside-others.md):
  COSE ECDH with AES key wrap is a recipient of COSE_Encrypt and COSE_Mac beside others.
- [Support and compatibility policy](https://jose.ncode.io/reference/support-policy/): what a version number promises,
  which .NET releases the packages target, which versions get security fixes and how a public API is deprecated and
  removed.
