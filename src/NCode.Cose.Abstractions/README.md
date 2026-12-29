<!-- template:package-header -->
# NCode.Cose.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Cose.Abstractions%2FNCode.Cose.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Cose.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of CBOR Object Signing and Encryption (COSE, RFC 9052 / 9053) for NCode.Jose: the labels and values of
COSE maps, the algorithm, key type and curve vocabularies as registered data, the signer, recipient, verification and
countersignature parameters, the `COSE_Key` converter, the `ICoseSerializer` and the `CoseLibrary` marker.
`CoseAlgorithms` and `CoseKeyTypeDescriptors` describe the post-quantum ML-DSA signatures, `ML-DSA-44`, `ML-DSA-65`
and `ML-DSA-87` (FIPS 204, RFC 9964), and their `AKP` key type. The rule a certificate chain policy obeys is
`X509AnchoredChain.ThrowIfUnsafe` of `NCode.Jose.Abstractions`.

## Registration

The package holds contracts only and registers nothing: `AddCoseLibrary()` from `NCode.Cose` registers their
implementations.

## Related Packages

- `NCode.Cose` is the implementation.
- `NCode.Cwt.Abstractions` builds the CWT contracts on these.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1409](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md):
  COSE messages are an opt-in package family.
- [ADR-1654](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md):
  a COSE signer's x5chain supplies its key only once the caller's X509ChainPolicy builds it to the caller's own trust
  anchors.
- [ADR-1655](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1655-a-cose-countersignature-is-rfc-9338s-version-2-written-into-an-encoded-message-and-verified-one-by-one-against-the-layer-it-counters.md):
  a COSE countersignature is RFC 9338's version 2, written into an encoded message and verified one by one against
  the layer it counters.
- [ADR-1670](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1670-a-standalone-cose-countersignature-carries-tag-19-and-a-cwt-is-countersigned-and-its-countersignatures-required-through-ncode-cwt.md):
  a standalone COSE countersignature carries tag 19, and a CWT is countersigned and its countersignatures required
  through NCode.Cwt.
- [ADR-1683](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1683-the-cose-and-cwt-parameters-and-options-own-their-collections-and-an-anchored-chain-builds-from-the-policy-it-checks.md):
  the COSE and CWT parameters and options own their collections, and an anchored chain builds from the policy it
  checks.
- [ADR-1733](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1733-cose-and-cwt-decrypt-asynchronously-so-a-recipient-key-in-a-key-management-service-unwraps-the-content-key.md):
  COSE and CWT decrypt asynchronously, so a recipient key in a key management service unwraps the content key.
- [ADR-1739](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1739-a-cose-mac-message-verifies-asynchronously-so-a-recipient-key-in-a-key-management-service-unwraps-its-mac-key.md):
  a COSE MAC message verifies asynchronously, so a recipient key in a key management service unwraps its MAC key.
- [Support and compatibility policy](https://jose.ncode.io/reference/support-policy/): what a version number promises,
  which .NET releases the packages target, which versions get security fixes and how a public API is deprecated and
  removed.
