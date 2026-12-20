# 1568. A remote key provider is described by data and reads, signs and decrypts by key identifier

- **Status:** Moved to [NCodeGroup/Secrets ADR-1568](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/docs/decisions/1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

A key that a key management service holds signs, decrypts and agrees keys through the key model's
`IRemoteKeyProvider`
([ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md)), and
each service's provider is an opt-in package of the product
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
decision 4). These forces shape the provider contract:

- **Data consumers reach providers.** Code that validates a configuration, or lists what a host offers, asks which
  algorithms a provider holds; if it resolved providers, a provider's constructor could read options, build a client or
  call the network.
- **A creation that is retried or fails after the service acted leaves a key.** An SDK that retries a key-creation call
  can create two keys, and a provider that creates a key and then fails a check (usage, spec, public key, size, curve)
  or is cancelled drops the identifier of a key it created. A key that no record names is never destroyed.
- **Exception types must tell a retry from a refusal.** A response that fails an integrity check is worth repeating; a
  key the provider refuses is not.
- **Signatures are returned as arrays.** Each signature would allocate an array that the caller then copies into its own
  buffer.
- **A location serves creating and listing keys.** Each vendor has a key-creation location: `Region` for AWS KMS,
  `VaultUri` for Azure Key Vault and `KeyRing` for Google Cloud KMS. A provider uses it only to create and list keys
  and, in `IsInLocation`, to tell whether a key lies in it; it reads, signs with, decrypts with and destroys a key where
  the key's own identifier names it. A host that only uses keys an operator created has no location to name, and an
  identity without permission to create or list keys still uses them.

This record holds decisions 1 to 11 and 13 of
[NCodeGroup/identity ADR-1474](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1474-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md),
and the text form of a remote key's reference from its decision 12, read at `v0.7.4` on 2026-12-05.

## Decision

**A remote key provider is described by data that a source publishes, creates a key in one unretried call and returns
its identifier before anything else can fail, signs into the buffer the caller supplies, and creates and lists keys
only when its descriptor says it has a key-creation location. A provider never destroys a key on its own; the caller
that created the key does.**

1. **The contract is `IRemoteKeyProvider` (`NCode.Jose.Secrets.RemoteKeys`).** Its `Name` selects one key management
   service. `CreateKeyAsync` answers `RemoteKeyCreationResult { KeyId }` as soon as the service reports the key.
   `GetPublicKeyAsync(RemotePublicKeyRequest, IBufferWriter<byte>, CancellationToken)` writes the key's DER-encoded
   `SubjectPublicKeyInfo` into the caller's writer and checks usage, spec and algorithm against the request's row.
   `SignAsync`, `DecryptAsync` and `DeriveSharedSecretAsync` write into the caller's `Memory<byte>` and return
   `ValueTask<int>`. `DestroyKeyAsync` completes for a missing, disabled or scheduled key, and `ListKeysAsync`,
   `RetagKeyAsync` and `IsInLocation` serve a host's sweep of the keys it created. A provider whose service lacks an
   operation throws `NotSupportedException` for it, and no row selects it. A provider never destroys a key on its own,
   so destruction stays in one bounded, logged place of the caller's.
2. **Providers and rows are data.** `IRemoteKeyDescriptorSource` publishes `Providers`
   (`RemoteKeyProviderDescriptor { Name, CreatesKeys }`) and `Algorithms`; a package registers one, so anyone adds
   rows, and a source may describe no provider. `IRemoteKeyDescriptorCatalog` is built from the sources only and
   exposes `Providers` in ordinal name order, `Algorithms` and `TryGetAlgorithm`, with the extension members
   `ProvidersThatCreateKeys`, `TryGetProvider` and `CreatesKeys`. `IRemoteKeyProviderCatalog` exposes only
   `TryGetProvider`, and its construction fails when the registered providers and the described providers differ.
3. **Reading data never constructs a provider.** Code that validates a setting, checks a host's configuration or lists
   what a host offers reads the descriptor catalog, never the provider catalog. A provider's constructor does no I/O,
   reads no options value and creates no client, as `IRemoteKeyProvider` documents.
4. **The descriptor catalog fails at construction** on a provider name that is not lowercase letters and digits in
   groups separated by single hyphens (`RemoteKeyReference.IsValidProviderName`), a name described twice, or two rows
   with one selector. Rows of a provider that no source describes are kept. The provider catalog fails the same way on
   an invalid name or a name registered twice.
5. **Rows are `RemoteKeyAlgorithm`** (`Provider`, `Algorithm`, `SecretType`, `KeySizeBits`, `Curve`, `KeySpec`, `Use`,
   `Selector`), an abstract record with three sealed kinds: `RemoteSigningAlgorithm` (`sig`; `SigningAlgorithm`,
   `DigestAlgorithm` or null, `IsDerEncodedSignature`), `RemoteDecryptionAlgorithm` (`enc`; `EncryptionAlgorithm`) and
   `RemoteKeyAgreementAlgorithm` (`enc`; `KeyAgreementAlgorithm`). The kinds are three because `IRemoteKeyProvider` has
   three key operations, so another kind takes another operation on the contract; rows stay open, and
   `RemoteKeyAlgorithmSelector` (provider, algorithm, secret type, key size and curve) selects one ordinally.
6. **The location is optional and says whether the provider creates keys.** Each vendor's options validator checks
   `Region`, `VaultUri` or `KeyRing` only when it is set, and null or empty means unset; every other option keeps its
   check. `RemoteKeyProviderDescriptor.CreatesKeys` is `true` by default, and each vendor's descriptor source takes the
   vendor's options and sets it to whether the location is set. The catalog reads the sources when it is built, and the
   options are bound from configuration and checked by a validator that reads no service, so a consumer that resolves
   the catalog inside its own options validation builds them without a cycle. Without a location a provider works by
   key identifier, and its `CreateKeyAsync` and `ListKeysAsync` throw `InvalidOperationException`.
7. **Only a provider that creates keys creates or lists them.** A consumer that creates or lists keys asks the
   descriptor catalog first (`CreatesKeys`, `ProvidersThatCreateKeys`) and refuses any other provider with
   `RemoteKeyRefusedException` before it calls the provider, with the one refusal text
   `RemoteKeyRefusals.CreatesNoKeys`: "The remote key provider '{name}' creates no keys: it has no key-creation
   location." Reading, signing with, decrypting with, agreeing with and destroying a key by its identifier work in any
   registered provider.
8. **A key-creation call is made exactly once.** AWS creation runs on a client whose `MaxErrorRetry` is 0
   (`AwsKmsClientConfiguration.CreateWithoutRetry`), Azure creation on a `KeyClient` whose `MaxRetries` is 0, and Google
   creation with call settings that allow one attempt. A repeatable call (read, sign, decrypt, destroy) keeps the SDK's
   explicit retry: AWS's standard retry mode with `MaxErrorRetry` 3, Azure's exponential retry with 3 retries from
   500 ms to 8 s, and Google's 4 attempts with jittered backoff from 200 ms to 4 s. The product adds no retry layer, and
   a caller whose creation fails creates the key again later.
9. **Creation hands the key on before anything can fail.** `CreateKeyAsync` returns the identifier before the caller
   reads or checks the key, so the caller owns the key from then on: when anything after creation fails, such as the
   read of its public half, the provider's check of its usage and spec, the caller's own size and curve check, or
   cancellation, the caller destroys the key through `DestroyKeyAsync` or hands it to the one place that destroys its
   keys.
10. **A failed integrity check is an `IOException`, a refused key is a `CryptographicException`.** An `IOException`
    ("the call can be retried") is thrown for a response that fails an integrity check: a checksum mismatch, or a
    response that names a key, a key version or an algorithm other than the one requested. A `CryptographicException`
    is thrown for a key or ciphertext the provider refuses: its usage, spec, algorithms or key type, a missing or
    malformed public key or created identifier, or a ciphertext or a peer public key the service refuses. An unreadable
    key identifier is an `ArgumentException`.
11. **Signing writes into the caller's buffer.** `RemoteKeySigning` in `NCode.Jose.Secrets` hashes the signing input,
    when the row names a digest, into a buffer rented with `BufferFactory.Rent` and `isSensitive: false`
    ([ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md)),
    has the provider write a row's signature that is not DER straight into the caller's buffer, and converts a DER
    ECDSA signature to `r‖s` (halves of `(KeySizeBits + 7) / 8` bytes) through the strict `EcdsaSignatureConverter`,
    which parses with `AsnDecoder`. The AWS provider passes an array-backed input to its SDK without copying
    (`MemoryMarshal.TryGetArray`); the Azure provider copies the digest, because its SDK takes an array of exactly the
    digest's length.
12. **A reference's text form is data.** `RemoteKeyReference` names a key by its provider's name and the service's
    identifier, and keeps its text form, `{Provider}:{KeyId}`: `TryParse` splits it at the first `:`, `ToString`
    formats it, and the constructor checks the provider name. A value type's own wire form is data. The caller computes
    `RemoteKeyCreationRequest.GroupName`, and `ListKeysAsync` lists only the keys whose group begins with
    `RemoteKeyGroupNames.Prefix` and that carry the request's deployment.
13. **Registration is `Add<Vendor>RemoteKeyProvider` and `Add<Vendor>RemoteKeyProviderIfConfigured`,** extending
    `IServiceBuilder<SecretsLibrary>`
    ([ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)),
    binding `SecretProtection:RemoteKeyProviders:<Vendor>` strictly with `ValidateOnStart`, and registering the
    vendor's client factory with `TryAdd`. `Add<Vendor>RemoteKeyProviderIfConfigured` registers the provider only when
    its section exists, for a host whose section is the operator's consent to reach that service with the host's
    identity. A host may register every vendor unconditionally, because a provider does no I/O until it is used and
    reads each key where the key's identifier names it.

## Options considered

- **A provider destroys the key it refuses.** Rejected: each provider would carry its own copy of bounded, logged
  destruction, and a provider cancelled after creation would still lose the identifier.
- **An exception that carries the created identifier.** Rejected: each provider must remember to wrap every failure
  after creation, and a failure it misses leaves a key.
- **Retry only throttling on creation.** Rejected: the AWS and Azure SDKs cannot limit retry to throttling for one
  operation without replacing their pipeline.
- **One catalog for descriptors and providers.** Rejected: the consumers of data would construct providers.
- **A required location.** Rejected: a host that only uses keys has no location to give, and a value that only
  satisfies a validator can disagree with the keys.
- **An `Enabled` option.** Rejected: a second switch beside the location that can disagree with it, and a provider with
  a location and `Enabled` off is a state no consumer needs.
- **The provider reading the location.** Rejected: a provider that reads an option in its constructor breaks the rule
  that reading data never constructs one, so its source reads the option and the descriptor carries the result.
- **Descriptors from sources, an optional location that sets `CreatesKeys`, one unretried creation, and signing into
  the caller's buffer (chosen).**

## Consequences

- A throttled creation fails, and the caller creates the key again later.
- A key that a caller created and could not keep is destroyed in one place of the caller's, whichever provider created
  it.
- A signature written into the caller's buffer allocates no array for a row whose signature is not DER.
- A configuration is validated, and a host lists its providers, without constructing a provider.
- A least-privilege identity uses a key a service already holds without permission to create keys.
- A provider that loses its location creates and lists no keys, so a sweep through it stops seeing the keys it created.
- `GetPublicKeyAsync` reads the public half of any key a provider holds.
- Smell: a provider constructor that reads an options value or calls the service, a provider that destroys a key on its
  own, a retry around `CreateKeyAsync`, or a creation or listing through a provider whose descriptor's `CreatesKeys` is
  `false`.

## References

- [NCodeGroup/identity ADR-1474](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1474-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)
  — decisions 1 to 11 and 13, and decision 12's reference text form, split from it
- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — the registration builder
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — opt-in packages
- [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md) — the
  key model's packages
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — the rental
- `src/NCode.Jose.Secrets.Abstractions/RemoteKeys/IRemoteKeyProvider.cs` — the contract
- `src/NCode.Jose.Secrets/RemoteKeys/DefaultRemoteKeyDescriptorCatalog.cs` — the descriptor catalog
- `src/NCode.Jose.Secrets/RemoteKeys/DefaultRemoteKeyProviderCatalog.cs` — the provider catalog
- `src/NCode.Jose.Secrets/RemoteKeys/RemoteKeySigning.cs` — signing into the caller's buffer
- [#18](https://github.com/NCodeGroup/Jose/issues/18) (this decision)
