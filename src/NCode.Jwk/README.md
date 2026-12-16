<!-- template:package-header -->
# NCode.Jwk

[![CI](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jwk%2FNCode.Jwk.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Jwk#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-jose.ncode.io-512BD4)](https://jose.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Jose)](https://github.com/NCodeGroup/Jose/blob/main/LICENSE.txt)
<!-- /template:package-header -->

First-class **JSON Web Key** (JWK, RFC 7517), **JSON Web Key Set** (JWKS, RFC 7517 §5), and **JWK Thumbprint** /
**Thumbprint URI** (RFC 7638 / RFC 9278) types of the NCode.Jose product — a rich, serializable key model (`JsonWebKey`,
`JsonWebKeySet`) used by the JOSE libraries. It holds every key type, the post-quantum `AKP` keys of ML-DSA (RFC 9964)
among them.

## Why there is no `NCode.Jwk.Abstractions` package

This is intentional, and it is the one place in the family where a type is deliberately **not** split into a contracts
package. The decision is
[ADR-1119](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md).
In short:

- **Our `*.Abstractions` packages hold contracts only — no logic.** That rule is what the whole Abstractions/impl split
  exists to enforce.
- **A JWK is a genuinely *used*, behavior-bearing type**, not a dumb DTO. It produces its typed members, computes the
  RFC 7638 canonical thumbprint, and is consumed to verify proofs and assemble a JWKS. That behavior must not live in an
  abstractions package — so a JWK type cannot simply be dropped into one.
- **A "dumb DTO" JWK is duct tape.** A logic-free `JsonWebKey` DTO (typed members + `[JsonExtensionData]`) in an
  abstractions package satisfies the no-logic rule on paper but leaves every real consumer hand-rolling `JsonObject` /
  `JsonElement` and converting only at the serialization edges: the type is bolted on, not used.
- **It must be first-class across the JOSE stack.** `NCode.Jose.Abstractions` holds each key type's JSON Web Key
  projection, whose contracts name the JWK types, so a single shared JWK type cannot live in an abstractions package,
  and putting a behavior-bearing type in `NCode.Jose.Abstractions` would violate the no-logic rule.

The resolution is to ship the rich, behavior-bearing JWK model as **its own dedicated, logic-bearing library** —
neither an abstractions package nor folded into JOSE. Consumers that need JWK depend on this package directly; there is
no contracts-only companion to depend on, by design.

## Contributing a key type

A `JsonWebKey` carries a `JsonWebKeyTypeDescriptor` that names its thumbprint members and its private members. The IANA
key types (`RSA`, `EC`, `OKP`, `oct` and `AKP`) are built in as `JsonWebKeyTypeDescriptors`. A contributed key type
returns its own descriptor from the `JwkKeyType` of its `IJsonWebKeyProjection`, and code that resolved it constructs
`new JsonWebKey(element, descriptor)` so the key uses that type's rules. The standard private member names stay private
for every key type. See
[ADR-1119](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md).
A set read with `JsonWebKeySet.Parse(json, keyTypeDescriptors)` or `new JsonWebKeySet(element, keyTypeDescriptors)`
builds each key of a supplied type with its descriptor; pass the `JwkKeyType` of each
`IJsonWebKeyProjectionCatalog.Projections` entry (a `null` descriptor throws `ArgumentException`). A set deserialized
through `System.Text.Json` uses the standard descriptors only.

## Public members only

A `JsonWebKey` holds only a key's public members. Every constructor and `JsonWebKey.Parse` throw `ArgumentException`
when the members carry a standard private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` or `priv`) or, for a key
built with a descriptor, one of the descriptor's `PrivateMembers`; the message names the member, never its value. An
`oth` whose value is an empty array lists no prime, so it is no private member: a set that Microsoft.IdentityModel's
`JsonWebKeySet` writes with `System.Text.Json`'s defaults, which gives each key `"oth":[]`, reads. Each refusal's
`ParamName` names the caller's own argument, such as `json` for `JsonWebKey.Parse` and `JsonWebKeySet.Parse`,
`members` for a constructor that takes a `JsonObject` and `element` for one that takes a `JsonElement`. A
`JsonWebKeySet` whose key carries a private member is refused whole. An `oct` key holds only its metadata, since its `k`
is private. Code that reports a private key with an error of its own tests the members first with
`JsonWebKey.ContainsPrivateKeyMaterial(element, descriptor)`, then builds the key. `ToString()` names a key by its
`kty` and `kid`, and a set by its number of keys and their names; `ToJsonString()` returns the JSON. A private key
belongs in the key model of `NCode.Secrets`, never in a `JsonWebKey`. See
[ADR-1573](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)
and
[ADR-1699](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1699-an-oth-member-that-is-an-empty-array-carries-no-private-key-and-the-json-web-key-screen-passes-it.md).

`JsonSerializer.Deserialize` reports a key or a set the model refuses, such as one that carries a private member, a
key without `kty` or a set without its `keys` array, as a `JsonException`, as it does any document it can't read: its
message is the refusal's, its `Path` names where the value sits in the document, and its `InnerException` is the
refusal's `ArgumentException`, whose `ParamName` is `null`. See
[ADR-1583](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1583-system-text-json-reports-a-refused-json-web-key-or-jwk-set-as-a-jsonexception-that-carries-the-refusal.md).

## Thumbprint URI hash names

`ComputeThumbprintUri(HashAlgorithmName)` names SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 and SHA3-512 by their
names in the IANA [Named Information Hash Algorithm Registry](https://www.iana.org/assignments/named-information)
(`sha-256` … `sha3-512`), as RFC 9278 §4 requires. For another hash the framework computes, pass its registry name to
`ComputeThumbprintUri(HashAlgorithmName, string)`. A truncated hash name, such as `sha-256-128`, is never produced. See
[ADR-1119](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md).

Every thumbprint method refuses a hash algorithm with no name, `MD5`, whose collision resistance is broken (RFC 6151),
and a hash the platform doesn't implement, with an `ArgumentException` that names it. See
[ADR-1571](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1571-a-jwk-thumbprint-refuses-the-hash-names-hashalgorithmnameextensions-refuses.md).

## Registration

The package registers nothing: it is free of dependency injection, so any code constructs and reads a
`JsonWebKey` or a `JsonWebKeySet` directly. The key types a host contributes reach it through the projections that
`NCode.Jose.Abstractions`' `IJsonWebKeyProjectionCatalog` lists.

## Related Packages

- `NCode.Jose.Json` holds the JSON value model this package builds on.
- `NCode.Jose.Abstractions` uses it for each key type's JSON Web Key projection and for JOSE headers and key sets; the
  key model, `NCode.Secrets.Abstractions` and `NCode.Secrets`, doesn't reference it.

## Documentation

- [NCode.Jose](https://github.com/NCodeGroup/Jose#readme), the product's overview.
- [ADR-1119](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md):
  a DI-free JWK package models keys, sets and thumbprints, and key types register their rules.
- NCode.Jose is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([ADR-1547](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)).
