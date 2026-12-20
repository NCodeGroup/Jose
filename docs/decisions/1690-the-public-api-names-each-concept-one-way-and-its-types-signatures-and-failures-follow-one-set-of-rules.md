# 1690. The public API names each concept one way, and its types, signatures and failures follow one set of rules

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** NCode Group
- **Amends:** 1538

## Context

The repository packs eighteen packages, and the `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt` files beside
each project list every public type and member. Every package ships stable from the product's first stable release
([ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md)),
and from then on a public type or member changes only in a major release
([project-template ADR-0131](project-template/0131-public-api-is-tracked-and-evolves-compatibly.md)), so the names
and shapes of the API are settled before that release.

The C# instruction files hold the general rules of a public API, such as narrow visibility, sealed leaf types and
read-only collection interfaces in signatures, and records hold rules of the product's own: registration through
NCode.Registration's builders
([ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)),
`.Abstractions` and implementation pairs
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)),
open vocabularies ([ADR-1554](1554-vocabularies-are-open-unless-provably-closed.md)), failure codes
([ADR-1564](1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md)),
asynchronous signing
([ADR-1565](1565-signing-and-content-key-unwrapping-are-asynchronous-from-the-jose-algorithm-to-every-caller.md)) and
the collections that parameters own
([ADR-1683](1683-the-cose-and-cwt-parameters-and-options-own-their-collections-and-an-anchored-chain-builds-from-the-policy-it-checks.md),
[ADR-1686](1686-the-jose-jwt-and-sd-jwt-parameters-and-options-own-their-collections-and-keep-a-json-dictionarys-order.md)).
A review of the eighteen packages' `PublicAPI` files and the code behind them on 2026-12-15 found two names for
several concepts, such as `…Options` and `…Parameters` for a value passed to one call, `Encode` and `Issue` for
creating a token, and `Code` and `Name` for the string that identifies an algorithm, and shapes that depart from those
rules, such as unsealed leaf types, `IEnumerable<T>` parameters and a DPoP proof check that reports a description
without a failure code.

The specifications name the concepts. The registry of JOSE algorithms calls an algorithm's identifier its "Algorithm
Name" (RFC 7518 §7.1.1). The `iss` claim "identifies the principal that issued the JWT" (RFC 7519 §4.1.1), and the
CWT `iss` claim has the same meaning (RFC 8392 §3.1.1). RFC 7519 §7.2 is "Validating a JWT" and RFC 8392 §7.2
"Validating a CWT". RFC 9901 names the roles of an SD-JWT Issuer, Holder and Verifier, and its Issuer "issues" an
SD-JWT. .NET's naming rule CA1711 rules out the suffix `Delegate`
([CA1711](https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca1711)). Each was read on
2026-12-15.

## Decision

**Each concept of the public API has one name, its specification's term where one exists, and every public type and
signature follows the rules below; each change the rules require is an issue of its own, and each shape the rules
keep is listed with its reason.**

1. **Names.** One concept has one name across every package:

   | Concept | Name | Such as |
   | --- | --- | --- |
   | A value a caller passes to one call | `…Parameters` | `JwtValidationParameters`, `CoseVerificationParameters` |
   | Settings a host configures through `IOptions<T>` or an `Action<T>` callback | `…Options` | `CoseOptions`, `ValidateIdTokenOptions` |
   | The outcome of a check that reports a failure without throwing | `…Result` | `JwtValidationResult`, `SdJwtVerificationResult` |
   | Creating a token from claims | `Issue`: `I…Issuer`, `IssueAsync`, `…IssuanceParameters` | `ICwtIssuer`, `ISdJwtIssuer` |
   | Writing and reading a JOSE or COSE message | `Encode` and `Decode` | `JoseEncoder.EncodeAsync`, `IJoseSerializer.DecodeAsync` |
   | Checking a JWT, a CWT or a DPoP proof against a policy | `Validate`: `I…Validator`, `ValidateAsync` | `IJwtValidator`, `ICwtValidator` |
   | Checking a signature, a MAC or an SD-JWT presentation | `Verify`: `I…Verifier`, `Verify…` | `ICoseSerializer.Verify`, `ISdJwtVerifier` |
   | The string that identifies an algorithm, a curve or a digest | `Name` | `AlgorithmCurve.Name`, `SdJwtDigestAlgorithm.Name` |
   | The integer that identifies a COSE algorithm, key type or curve | `Identifier` | `CoseAlgorithm.Identifier` |
   | A machine-readable failure | `FailureCode`, from a `…FailureCodes` class | `JwtValidationFailureCodes` |
   | A set composed once from registrations and looked up by name or identifier | `I…Catalog`, with `TryGet…` | `ICoseAlgorithmCatalog` |
   | A set that changes at run time through NCode.LiveCollections | `I…CollectionProvider` | `IAlgorithmCollectionProvider` |

   A class of constants takes the plural of its specification's term: `…Names` for JSON member names, `…Labels` and
   `…Keys` for the CBOR labels and claim keys of RFC 9052 and RFC 8392, `…Identifiers` and `…Types`. "Code" names only
   a failure code, except where a specification uses the word, such as the OAuth authorization `code` of
   `AuthorizationParameterNames.Code`. A concept that more than one specification of the product has carries its
   specification's prefix, such as `JwtValidationParameters` beside `CwtValidationParameters`. A JOSE object in either
   serialization is a `JoseToken`, and `Jwt` in a name means a JSON Web Token only. `SelectiveDisclosureJwt` spells its
   name out, because `SdJwt` is the last segment of its namespace. A compound keeps .NET's one-word form, `Lifetime`
   and never `LifeTime`, and no type's name ends in `Delegate`. The registration classes keep the names that ADR-1553
   decision 6 gives them.
2. **Namespaces.** A public type's namespace is its package's root namespace or a feature namespace under it, such as
   `NCode.Jose.Algorithms`, `NCode.Jwt.Validation` or `NCode.Cwt.Issuance`. A folder that groups one kind of type, such
   as exceptions or options, or that sits inside a feature's folder, such as `Validation/Requirements`, adds no
   namespace, so moving a type between such folders never changes its namespace. This amends decision 5 of
   [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md),
   which makes each folder a sub-namespace. `NCode.Jose.EdDsa.Keys` and `NCode.Jose.EdDsa.KeyTypes` are features: they
   mirror `NCode.Secrets.Keys` and `NCode.Secrets.KeyTypes`, whose types they extend.
3. **Visibility.** A type or member is public only when a consumer needs it: a contract a consumer implements or
   resolves, an entry point, data a consumer constructs or reads, or an extension point that an opt-in package or a
   consumer contributes to, such as the `Algorithm` base classes, `IEcdhKeyAgreement` and
   `EccSignatureAlgorithmSpecification`. A type that only its own implementation package uses is internal there, never
   public in its `.Abstractions` package. A result's static `Success` and `Fail` factories are public, so a consumer's
   test double of a validator can return a result. The foundation packages `NCode.Jose.Json`, `NCode.Jose.Time` and
   `NCode.Jwk` hold the building blocks that every package of the product may reference (ADR-1557 decision 3), so their
   types are public, and `NCode.Jwk`'s README sends a consumer that needs JWK to depend on it directly. None of their
   types carries `EditorBrowsable`.
4. **Extensibility.** A public type is `sealed` unless it is designed for derivation: every data, parameters, options,
   result, context and record type, and every exception that no type derives from, is sealed. The types designed for
   derivation are the exception bases `JoseException`, `JoseEncryptionException` and `JwtValidationException`, the
   algorithm base classes, `JoseToken`, `JoseCredentials`, `OkpSecretKey`, `JwtProfileBuilder`,
   `JwtValidationHandler<TRequirement>`, and the ASP.NET Core events classes, which follow ASP.NET Core's events
   pattern. A member is `virtual` only where a
   derived class replaces it, and a member that applies a check is never virtual, so no derived class skips the check,
   such as the check of a remote signature in `SignatureAlgorithm.SignAsync` (ADR-1565 decision 1). A replaceable
   service or strategy is an interface
   ([ADR-1552](1552-behavior-is-a-service-or-a-strategy-collection-and-the-product-has-no-mediator-seam.md)); an
   abstract class is a base that contributors derive from with shared logic, such as the algorithms, or a type the
   product builds and returns, such as `JoseEncoder`.
5. **Placement.** ADR-1557 decides what an `.Abstractions` package holds. A host's options type is data of its
   capability, so it lives in the capability's `.Abstractions` package, where an implementation that replaces the
   default reads the same options; a package without an `.Abstractions` package, such as `NCode.Jwt.SdJwt` and
   `NCode.Jwt.AspNetCore`, holds its own. `JwtValidationHandler<TRequirement>` stays in `NCode.Jwt`, beside the
   `AddJwtValidationHandler<THandler>()` that registers a handler.
6. **Options and registration.** An options type is `sealed`, its settable members are `{ get; set; }`, because
   `Configure<T>` and an `Action<T>` callback assign them after construction, and each default is the safe value. An
   options type that a host binds through `IOptions<T>` is also checked when the host starts, by an
   `IValidateOptions<T>` registered with `ValidateOnStart()`; an options type that a call takes through an
   `Action<T>` callback, such as `ValidateIdTokenOptions`, has no host start to check it. A collection a host binds
   from configuration is a `List<T>` (ADR-1686 decision 6). The `init` members of the C# instruction file's options
   rule bind the parameters types. Registration follows ADR-1553, and a library that has one options type of its own
   takes `Add…(Action<TOptions>)` beside `Add…()`. The `NCode.Jose` capability, the pair `NCode.Jose.Abstractions` and
   `NCode.Jose`, has three options types, `JoseSerializerOptions`, `DPoPNonceOptions` and `MemoryReplayCacheOptions`,
   and a host configures each with `services.Configure<T>()`.
7. **Asynchronous members.** An asynchronous member returns `ValueTask` or `ValueTask<T>`, ends in `Async` and takes a
   `CancellationToken` as its last parameter, with no default value, and an asynchronous delegate or callback has the
   same shape. A member is asynchronous only where it can reach a remote key or the network (ADR-1565): one that only
   parses, verifies with a key it is given, or computes a COSE MAC or encryption is synchronous.
8. **Failures.**
   - An argument that breaks a member's contract throws `ArgumentException`, `ArgumentNullException` or
     `ArgumentOutOfRangeException`.
   - A member of `IJoseSerializer`, `JoseEncoder` or `ICoseSerializer` that encodes, decodes, verifies or decrypts a
     message throws an exception derived from `JoseException`, such as `JoseInvalidSignatureException` or
     `CoseException`, when the message fails. `ICoseSerializer.VerifyCountersignatures` reports each countersignature
     in a `CoseCountersignatureResult`, since one message holds several.
   - A check of a token or a proof returns a `…Result` and never throws for a token or proof that fails: the result has
     `IsValid`, a `FailureCode` from an open vocabulary (ADR-1554, ADR-1564), a `FailureReason` in words that never
     hold the token, and `Exception` when a caught exception caused the failure.
   - A fetch throws `DiscoveryException`, which derives from `Exception` and not from `JoseException`, so code that
     catches `JoseException` never takes an outage for a bad token
     ([ADR-1619](1619-a-failed-discovery-fetch-throws-a-discoveryexception-with-a-machine-readable-code-and-a-stale-answer-is-logged.md),
     [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)).
   - A `Try…` member returns `bool` and gives its value through `[NotNullWhen(true)] out T? value`;
     `[MaybeNullWhen(false)] out T value` serves an unconstrained generic `T` only.
9. **Nullability and collections.**
   - A parameter that takes a sequence is an `IReadOnlyCollection<T>`, an `IReadOnlyList<T>`, an
     `IReadOnlyDictionary<TKey, TValue>` or a `params IEnumerable<T>`. A parameter the member writes to, such as the
     header that `KeyManagementAlgorithm.WrapKey` adds members to, is the mutable interface it writes.
   - A member that returns a sequence returns an `IReadOnlyCollection<T>` or an `IReadOnlyList<T>`, never an
     `IEnumerable<T>`, and a set of resolved keys is an `IReadOnlyCollection<SecretKey>` wherever it is resolved.
   - A collection property of a parameters or options type is a read-only interface over a copy of what is set
     (ADR-1683, ADR-1686), and a result's is a collection the library built.
   - A collection property is nullable only where `null` means what an empty collection can't, such as an allow-list
     that restricts nothing, an optional claim that isn't written or a metadata member that a document leaves out.
   - JSON members, such as extra header parameters, are an `IReadOnlyDictionary<string, object>`, and a JWT's or CWT's
     audiences are an `IReadOnlyList<string>` named `Audiences`. A signature names a BCL type where one serves, never a
     type of `Microsoft.Extensions.Primitives`.
   - Binary input is a `ReadOnlySpan<byte>` for a synchronous member and a `ReadOnlyMemory<byte>` for an asynchronous
     member, for one that keeps it and for one that reads CBOR, because `System.Formats.Cbor`'s `CborReader` takes a
     `ReadOnlyMemory<byte>`, as `ICoseSerializer.Verify`, `ICoseSerializer.AttachCountersignature`,
     `ICwtIssuer.Encrypt` and `ICoseKeyConverter.ReadPublicKey` do. An encoded COSE or CWT message is returned as a
     `byte[]` that the caller owns and a JOSE compact token as a `string`, and an `IBufferWriter<T>` overload writes
     into a buffer the caller rents.
10. **The changes.** The code makes each change below, as an issue of its own in this repository under the title the
    table gives, labelled `enhancement`:

    | Package | Issue | Rule |
    | --- | --- | --- |
    | `NCode.Jose.Abstractions` | Name a JOSE algorithm's identifier Name, not Code | 1 |
    | `NCode.Jose.Abstractions` | Name the JOSE serializer's and the DPoP proof's per-call inputs Parameters | 1 |
    | `NCode.Jose.Abstractions` | Give the JOSE serializer's header members as a dictionary | 9 |
    | `NCode.Jose.Abstractions` | Name the JOSE token types CompactJoseToken and JsonJoseToken | 1 |
    | `NCode.Jose.Abstractions` | Take and return read-only collections in JOSE algorithm and credential selection | 8, 9 |
    | `NCode.Jose.Abstractions` | Keep the JOSE algorithms' internal helpers internal and their checks non-virtual | 1, 3, 4 |
    | `NCode.Jose.Abstractions` | Seal the JOSE leaf exceptions and credentials, and move the exceptions to the namespace NCode.Jose | 2, 4 |
    | `NCode.Jose.Abstractions` | Report a DPoP proof's failure with a failure code | 8 |
    | `NCode.Jose.Abstractions` | Move JoseSerializerOptions to NCode.Jose.Abstractions | 5 |
    | `NCode.Jose.Abstractions`, `NCode.Jwt` | Give JoseEncoder and JwtValidationHandlerRegistration files of their own | C# instructions |
    | `NCode.Jwt.Abstractions` | Name JWT creation Issue, as CWT and SD-JWT do | 1, 2 |
    | `NCode.Jwt.Abstractions` | Make the JWT issuer's options configurable and checked at start | 5, 6 |
    | `NCode.Jwt.Abstractions` | Give a JWT's audiences as an IReadOnlyList of strings named Audiences | 9 |
    | `NCode.Jwt.Abstractions` | Take and return read-only collections in JWT validation | 8, 9 |
    | `NCode.Jwt.Abstractions` | Correct the JWT validation names | 1 |
    | `NCode.Jwt.Abstractions` | Seal the JWT parameters and leaf exceptions | 4 |
    | `NCode.Jwt.Abstractions` | Give JwtValidationParameters init members | 6 |
    | `NCode.Jwt.Abstractions` | Give JwtValidationResult a FailureReason | 8 |
    | `NCode.Cose.Abstractions` | Name the COSE serializer's per-call inputs Parameters | 1 |
    | `NCode.Cose.Abstractions` | Name the COSE key type Identifier and its JOSE algorithm Name | 1 |
    | `NCode.Cose.Abstractions` | Move CoseOptions to NCode.Cose.Abstractions in the namespace NCode.Cose | 2, 5 |
    | `NCode.Cose.Abstractions` | Take read-only collections and report reasons in COSE | 8, 9 |
    | `NCode.Jwt.SdJwt` | Name the SD-JWT per-call inputs Parameters and drop the Options namespace | 1, 2 |
    | `NCode.Jwt.SdJwt` | Take read-only collections in the SD-JWT constructors | 9 |
    | `NCode.Jwk` | Take read-only collections in the JWK constructors | 9 |
    | `NCode.Jose.Discovery.Abstractions` | Seal DiscoveryException | 4 |

11. **The shapes that stay.**
    - A package that registers on the product's builders keeps its main registration class `DefaultRegistration`, with
      another receiver shape in a sibling `…Registration` class (ADR-1553 decision 6). `NCode.Jwt.AspNetCore` and
      `NCode.Jose.DPoP.Http` register on ASP.NET Core's `AuthenticationBuilder` and `IHttpClientBuilder`, so each of
      their classes is named for what it registers, such as `JwtAuthenticationRegistration` and `DPoPProofRegistration`.
    - `IAlgorithmCollectionProvider` and `IAlgorithmCollection` keep their names: the set of JOSE algorithms changes at
      run time, and the provider's name follows the NCode.LiveCollections `ICollectionProvider<TItem, TCollection>` it
      extends, beside the `IAlgorithmCollection` it provides (decision 1).
    - `DiscoveryException` derives from `Exception` (decision 8).
    - `JwtAuthenticationEvents` and `DPoPAuthenticationEvents` are unsealed with virtual members (decision 4).
    - `JoseSerializerOptions.DisabledAlgorithms` is a `List<string>` a host binds, and
      `JwtValidationParameters.Requirements` is the `List<IJwtValidationRequirement>` that `AddRequirement` and the
      token profiles append to (ADR-1686 decision 6).
    - `JwtValidationParameters.ResolveValidationKeysAsync` is `{ get; set; }`, because `UseX509CertificateChain`,
      `UseJsonWebKeySetSource` and `UseProviderMetadataSources` assign it after the caller builds the parameters
      (decision 6).
    - `ObjectJsonConverterOptions` keeps its name and its `init` members: a host constructs it once and passes it to the
      `ObjectJsonConverter` constructor, so neither `Configure<T>` nor an `Action<T>` callback assigns it (decisions 1
      and 6).
    - `KeyManagementAlgorithm` takes the JWE header as an `IDictionary<string, object>` it writes to (decision 9).
    - `ObjectGraphExtensions.TryGetValue<T>` extends `IEnumerable<KeyValuePair<string, object>>`, the one interface
      that an `IDictionary<string, object>` and an `IReadOnlyDictionary<string, object>` share, so one lookup serves a
      header that a member writes to and a claim set that is read only (decision 9).
    - The nullable collection properties of the token profile builders, of the allow-lists of
      `JwtValidationParameters`, `CwtValidationParameters`, the `Validate…Options` and `DPoPAuthenticationOptions`,
      and of `ProviderMetadata` each give `null` a meaning of its own (decision 9).
    - A key binding JWT is bound to one Verifier, so `SdJwtKeyBindingOptions.Audience` and
      `SdJwtKeyBindingRequirement.Audience` are one string.
    - `TokenStatusRequirement` is a sealed class and the other JWT requirements are sealed records: decision 4 asks
      only that each is sealed.
    - `MapJsonWebKeySet` and `IClaimsIdentityFactory.CreateClaimsIdentity` take optional parameters in their only
      overload, as the C# instruction file allows.
    - `ICwtStatusListTokenService` issues and reads a CWT status list token, while a JWT status list token is issued
      through `StatusListTokenBuilder` and read through `IJwtStatusListTokenReader`, since the JWT token profiles
      issue through builders
      ([ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md))
      and CWT has no token profiles.
    - `DPoPNonceValidationResult` carries no `FailureCode`: its one failure is `use_dpop_nonce`
      ([ADR-1631](1631-the-dpop-server-nonce-is-a-random-value-a-nonce-service-rotates-required-only-when-the-host-asks-and-refused-with-use-dpop-nonce.md)).
    - `SelectiveDisclosureJwt`, the `NCode.Jose.EdDsa.Keys` and `NCode.Jose.EdDsa.KeyTypes` namespaces, the foundation
      packages' public types, the results' public factories, `IEcdhKeyAgreement`, `EccSignatureAlgorithmSpecification`,
      the `byte[]` that COSE and CWT return and `JwtValidationHandler<TRequirement>` in `NCode.Jwt` stay as decisions 1
      to 5 and 9 say.

## Options considered

- **Keep each shape and document the two names.** Rejected: a consumer learns two names for one concept in every
  package that has both, and from the first stable release no name changes outside a major release.
- **Take Microsoft.IdentityModel's names, such as `SecurityTokenDescriptor`, `TokenValidationParameters` and
  `CreateToken`.** Rejected: they name one JWT library's model, and the product's packages also implement COSE, CWT and
  SD-JWT, whose specifications name their own concepts.
- **Mark the types the product's own packages share `[EditorBrowsable(EditorBrowsableState.Never)]` instead of making
  them internal.** Rejected for a type that only its own implementation package uses: a hidden public type is still a
  contract until the next major release, and an internal one is none.
- **One name per concept, its specification's term, with the rules above, before the first stable release
  (chosen).**

## Consequences

- Each change of decision 10 renames or reshapes public API, and the guides, the README samples and the API map change
  with it, as the instruction files say; before the first stable release, no change keeps a second name for a renamed
  member.
- A consumer finds a concept under one name in every package, and each type or member the code adds takes its name from
  decision 1.
- Smell: a value passed to one call named `…Options`; `Encode` for creating a token or `Issue` for writing a message;
  `Code` for an algorithm's name; a namespace named for a kind of type; an unsealed public type that nothing derives
  from and that isn't listed in decision 4; an `IEnumerable<T>` parameter that isn't `params`, or an `IEnumerable<T>`
  return value; a `Try…` member whose `out` value isn't nullable; or a check of a token that throws for a token that
  fails.

## References

- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — decision 5, which decision 2 amends
- ADR-1552, ADR-1553, ADR-1554, ADR-1557, ADR-1564, ADR-1565, ADR-1619, ADR-1624, ADR-1683 and ADR-1686, whose rules
  the decisions above apply
- [ADR-1689](1689-every-package-ships-stable-at-one-shared-version-and-a-draft-specifications-api-is-marked-experimental.md):
  Every package ships stable at one shared version, and a draft specification's API is marked experimental
  — every package ships stable
- [`csharp.instructions.md`](../../.github/instructions/csharp.instructions.md) and
  [`csharp-production.instructions.md`](../../.github/instructions/csharp-production.instructions.md) — the C# rules
  these decisions apply and extend
- [RFC 7518 §7.1.1](https://www.rfc-editor.org/rfc/rfc7518#section-7.1.1),
  [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392) and
  [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901) — the specifications' terms
- [CA1711](https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca1711) — the reserved
  suffixes
- [#188](https://github.com/NCodeGroup/Jose/issues/188) (this decision)
