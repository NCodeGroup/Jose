<!-- template:package-header -->
# NCode.Jose.Abstractions

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose.Abstractions%2FNCode.Jose.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jose.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of the NCode.Jose product's JOSE library: the algorithm model (`Algorithm`, `SignatureAlgorithm`,
`KeyManagementAlgorithm`, `AuthenticatedEncryptionAlgorithm`, `CompressionAlgorithm`) and its `IAlgorithmCollection`,
the signing, encryption and key-management credentials, `CompactJoseToken`, the JOSE serializer and encoder, DPoP proofs and
their server-side checks (`IDPoPRequestValidator` and `IDPoPNonceService`), a key's JSON Web Key form
(`IJsonWebKeyProjection` and `IJsonWebKeyProjectionCatalog`), the replay cache (`IReplayCache`) and the JOSE
exceptions. `AlgorithmNames.DigitalSignature` names the post-quantum ML-DSA signatures, `ML-DSA-44`, `ML-DSA-65` and
`ML-DSA-87` (FIPS 204, RFC 9964), beside the classical ones.

The Token Status List of `NCode.Jose.StatusLists` (draft-ietf-oauth-status-list-21) is here too: `TokenStatusList` packs
each token's status in 1, 2, 4 or 8 bits and compresses the list, `TokenStatuses` names the registered statuses, and
`StatusListReference`, `StatusListToken` and `IStatusListTokenResolver` carry a token's reference, a verified list token
and the caller's way to fetch one, which `AddStatusListTokenResolver()` of `NCode.Jose.Discovery` implements over HTTP.

## Registration

The package holds contracts only and registers nothing: `AddJoseLibrary()` from `NCode.Jose` registers their
implementations. A package that signs, encrypts or contributes an algorithm references this package rather than the
implementation.

## Screening and Building a JSON Web Key

Each key type's `IJsonWebKeyProjection` exports a key's public half as a `JsonWebKey` and reads a public JSON Web Key
into the public key material its key type's descriptor imports.

Before it builds a `JsonWebKey` from members it read, such as a key of a JWK Set a client registers or a provider
publishes, a caller screens them with `catalog.ContainsPrivateKeyMaterial(element)` on the registered
`IJsonWebKeyProjectionCatalog`. It resolves the element's `kty` and tests the members under that key type's rules; an
element whose `kty` is missing, not a non-empty string or not registered counts as private when a member is a standard
private name or any registered key type's private member. Under any rules, an `oth` whose value is an empty array
lists no prime, so it is no private member.

Then `catalog.TryCreateJsonWebKey(element, out var key, out var projection)` builds the key: an element whose `kty` is
registered becomes a `JsonWebKey` under that key type's rules and returns its projection, whose `KeyType` finds the key
type's descriptor, which says whether the type suits the caller, such as `IsAsymmetric`; an element whose `kty` is not
registered becomes a `JsonWebKey` under the standard rules with a `null` projection, once no member is private to a
standard or registered key type; and an element whose `kty` is missing or not a non-empty string returns `false`. An
element that isn't a JSON object or carries a private member throws `ArgumentException`.

## Building a Certificate Chain

`X509AnchoredChain`, in the namespace `NCode.Jose.Certificates`, builds the chain of an end-entity certificate that a
sender supplied, such as in a JOSE `x5c` or a COSE `x5chain` header parameter, to the trust anchors of your
`X509ChainPolicy` alone. `ThrowIfUnsafe(policy, paramName)` throws `ArgumentException` for a policy whose `TrustMode`
isn't `CustomRootTrust`, whose `CustomTrustStore` is empty, or whose `VerificationFlags` allow an unknown certificate
authority, invalid basic constraints, a time that isn't valid or an invalid policy.

`TryBuild(certificates, policy, verificationTime, cancellationToken)` copies the policy once, applies that rule to the
copy and builds only from it, so a change to your policy during the call changes nothing the build trusts. It builds
at `verificationTime`, with the certificates after the first as intermediates, and without downloading a certificate:
first with no revocation check, then, when the policy's `RevocationMode` asks for one, with the policy's revocation
checking, so a certificate the sender supplied never makes the build fetch an address your anchors don't vouch for.
It returns `false` for a chain that doesn't reach an anchor. The COSE serializer and the JWT `x5c` resolver build
their chains through it, and a key resolver of your own can too.

A signer writes such a chain with `JoseSignatureParameters.IncludeCertificateChain`: the JOSE serializer puts the signing
key's certificate and its issuers' certificates in the signature's protected `x5c`.

## Experimental APIs

The Token Status List and SD-JWT VC follow Internet-Drafts, so their APIs here carry `ExperimentalAttribute`: every
type of `NCode.Jose.StatusLists`, the claim names `JoseClaimNames.Payload.Status`, `StatusList` and `Ttl` and the
token type `JoseTokenTypes.StatusListJwt` carry `[Experimental("NCJEXP0002")]`, and the claim names
`JoseClaimNames.Payload.Vct`, `VctIntegrity` and `AkaVcts` and the token type `JoseTokenTypes.SdJwtVc` carry
`[Experimental("NCJEXP0001")]`.

The compiler reports an error where code uses an experimental API until that code's project suppresses its ID, such as
with `<NoWarn>$(NoWarn);NCJEXP0001;NCJEXP0002</NoWarn>` in the project file, and a minor release may change or
remove it
([ADR-1689](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)).

## Related Packages

- `NCode.Jose` is the implementation.
- `NCode.Secrets.Abstractions`, from [NCodeGroup/Secrets](https://github.com/NCodeGroup/Secrets), holds the secret keys
  the credentials carry.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1592](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  the key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's.
- [ADR-1585](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1585-the-key-type-catalog-builds-a-json-web-key-under-its-registered-key-types-rules-and-reports-its-descriptor.md):
  the key type catalog builds a JSON Web Key under its registered key type's rules and reports its descriptor.
- [ADR-1584](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md):
  the key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails
  closed.
- [ADR-1389](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md):
  one algorithm name serves every key type and curve it declares.
- [ADR-1565](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md):
  signing and content-key unwrapping are asynchronous from the algorithm to every caller.
- [ADR-1668](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md):
  one type builds every x5c and x5chain to the caller's own trust anchors and states the rule their policy obeys.
- [ADR-1681](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1681-the-jose-serializer-writes-a-jwss-x5c-from-its-signing-keys-certificates-when-the-signatures-options-ask.md):
  the JOSE serializer writes a JWS's x5c from its signing key's certificates when the signature's options ask.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
