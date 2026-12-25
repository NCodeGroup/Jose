# 1610. The packages copy the key model's helpers they call, and only a key type an algorithm accepts needs a projection

- **Status:** Accepted (amended by 1715, 1720)
- **Date:** 2026-12-12
- **Deciders:** NCode Group
- **Amends:** 1592

## Context

NCode.Jose's packages reference `NCode.Secrets.Abstractions` alone, and only the tests and the site's samples
reference `NCode.Secrets` and `NCode.Secrets.AwsKms`
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md),
[ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md)
decision 2). NCode.Secrets 1.x is the key model's stable line: its public API follows Semantic Versioning
([NCodeGroup/Secrets ADR-1608](https://github.com/NCodeGroup/Secrets/blob/v1.0.1/docs/decisions/1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)).
Three of its traits reach NCode.Jose (NCodeGroup/Secrets `v1.0.1`, read 2026-12-12):

- **The helpers are in `NCode.Secrets`.** `KeySizesUtility`, `SecretKeyExtensions`,
  `SecretKeyMaterialProtectorExtensions` and `SecretKeyTypeDescriptorExtensions` are in the implementation package,
  and `NCode.Secrets.Abstractions` holds the contracts
  ([NCodeGroup/Secrets ADR-1603](https://github.com/NCodeGroup/Secrets/blob/v1.0.1/docs/decisions/1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  decision 2). The packages call `KeySizesUtility.IsLegalSize` 3 times, in `NCode.Jose.Abstractions` and
  `NCode.Jose`; `Validate<T>` 23 times, in `NCode.Jose` and `NCode.Jose.EdDsa`; `Protect` and `Unprotect` once each,
  in `NCode.Jose.EdDsa`; and `ImportPublicKey` 4 times, in `NCode.Jose`, `NCode.Cose` and `NCode.Jwt.SdJwt`.
- **`AddSecretsLibrary()` registers seven key types.** Beside `rsa`, `ecc`, `akp` and `symmetric`, it registers
  `ml-kem`, `slh-dsa` and `composite-ml-dsa`
  ([NCodeGroup/Secrets ADR-1597](https://github.com/NCodeGroup/Secrets/blob/v1.0.1/docs/decisions/1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md),
  [ADR-1605](https://github.com/NCodeGroup/Secrets/blob/v1.0.1/docs/decisions/1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md)),
  and each of them exports public keys. No algorithm of NCode.Jose takes their keys, and NCode.Jose has no JSON Web
  Key form for them ([ADR-1118](1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md)
  decision 8). ADR-1592's startup check fails a host for every registered key type that exports public keys and
  has no projection, so it stops a host that calls `AddSecretsLibrary().AddJoseLibrary()` on these three.
- **Two members shape the packages' code.** `AsymmetricSecretKey.HasPrivateKey` is abstract
  ([NCodeGroup/Secrets ADR-1595](https://github.com/NCodeGroup/Secrets/blob/v1.0.1/docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md)),
  so `OkpSecretKey` inherits it, and `AkpSecretKeyTypeDescriptor` is internal, so the tests take the AKP descriptor
  from the key type catalog. No member of NCode.Secrets needs to change for NCode.Jose
  ([#97](https://github.com/NCodeGroup/Jose/issues/97)).

## Decision

**Each package holds internal copies of the key model's helper members it calls, and the startup check fails a host
only for a registered key type that exports public keys, that a registered algorithm accepts and that has no JSON
Web Key projection.**

1. **Internal copies.** A package that calls a helper holds an `internal static` class of the helper's name, in its
   root namespace, with the members it calls, copied from NCode.Secrets: `KeySizesUtility` in
   `NCode.Jose.Abstractions`, `NCode.Jose` and `NCode.Jose.EdDsa`; `SecretKeyExtensions` in `NCode.Jose` and
   `NCode.Jose.EdDsa`; `SecretKeyMaterialProtectorExtensions`, with `Protect` and `Unprotect`, in
   `NCode.Jose.EdDsa`; and `SecretKeyTypeDescriptorExtensions` in `NCode.Jose`, `NCode.Cose` and `NCode.Jwt.SdJwt`.
   Each copy's summary names the type it copies. The packages keep referencing `NCode.Secrets.Abstractions` alone.
2. **The startup check.** A key type needs a projection when it exports public keys and a registered
   `KeyedAlgorithm` lists an `AlgorithmKeyType` whose `Accepts` takes the key type's `KeyClrType`. The check reads
   the algorithms from `IAlgorithmCollectionProvider` as the host starts. A key type no algorithm accepts has no
   JSON Web Key form in NCode.Jose, as any key type without a projection. Reading the algorithms is an exception to
   the rule in [`.github/instructions/csharp.instructions.md`](../../.github/instructions/csharp.instructions.md)
   that an options validator reads only dependency-free registrations, since the algorithm collection is built from
   services with dependencies of their own. The exception is safe: the options type
   `JsonWebKeyProjectionStartupCheck` is internal and only its registration and the check name it, so no service
   that builds the algorithm collection reads `IOptions<JsonWebKeyProjectionStartupCheck>`, and building the
   collection inside the options validation can't deadlock.

This record amends ADR-1592 decision 4 and its consequence that a key type is two registrations for JOSE: a key
type needs its projection for the host to start only when a registered algorithm accepts it.

## Options considered

- **The packages reference `NCode.Secrets`.** Rejected: an implementation package would depend on another product's
  implementation, against ADR-1557 and ADR-1592 decision 2, and every host would take it through
  `NCode.Jose.Abstractions`.
- **NCode.Secrets moves the helpers into `NCode.Secrets.Abstractions`.** Rejected: it reverses NCodeGroup/Secrets
  ADR-1603, which keeps behavior out of the contracts, for four small helpers.
- **Internal copies (chosen).** Each copy changes only when NCode.Secrets changes its helper, and a package's
  closure stays the contracts alone.
- **Projections for `ml-kem`, `slh-dsa` and `composite-ml-dsa`.** Rejected: no algorithm of NCode.Jose takes their
  keys, so their JSON Web Key forms would export keys no JOSE operation uses.
- **A list of key types the check skips.** Rejected: it goes stale with each NCode.Secrets release that adds a key
  type.
- **No startup check.** Rejected: a package that adds a key type and an algorithm for it without a projection would
  fail at its first export instead of as the host starts (ADR-1592).
- **Only key types an algorithm accepts (chosen).** The check covers every key type JOSE can use, and a key type
  JOSE can't use needs nothing from it.

## Consequences

- NCode.Jose takes an NCode.Secrets 1.x release without a code change unless the release changes a contract it calls.
  A fix to a helper reaches NCode.Jose when this repository copies it again.
- A package that adds a key type and an algorithm for it, such as `NCode.Jose.EdDsa`, registers the key type's
  projection, or the host fails as it starts.
- The check reads the algorithms registered when the host starts.
- **Smells:** a copy that differs from the NCode.Secrets helper it copies; a key type an algorithm accepts whose
  missing projection only its first export finds.

## References

- `src/NCode.Jose/JsonWebKeys/JsonWebKeyProjectionStartupValidator.cs`, the copies in each package's root folder,
  and `tests/NCode.Jose.Tests/JsonWebKeys/JsonWebKeyProjectionRegistrationTests.cs`
- [ADR-1592](1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  the key model as a product of its own, and the startup check this record amends.
- [#97](https://github.com/NCodeGroup/Jose/issues/97): taking NCode.Secrets 1.0.
