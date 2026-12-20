# 1573. A JSON Web Key holds only public members, and a key that carries a private member is refused

- **Status:** Accepted (amended by 1583, 1592, 1699)
- **Date:** 2026-12-05
- **Deciders:** NCode Group
- **Amends:** 1119, 1567, 1572

## Context

`JsonWebKey` in `src/NCode.Jwk/JsonWebKey.cs` is the product's one JSON Web Key model
([ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)). An
immutable `JsonElement` backs it and holds every member it is built from (ADR-1119 decision 2), and ADR-1119 decision 3
has its constructors, `Parse` and the `System.Text.Json` converters adopt the members they are given. RFC 7517 lets a
JSON Web Key carry a private key: the RSA members `d`, `p`, `q`, `dp`, `dq`, `qi` and `oth`, the EC and OKP `d` (RFC
8037), the AKP `priv` (RFC 9964) and the symmetric `k` (RFC 7517 Appendices A.2 and A.3). ADR-1119 decision 8 names
these the standard private members, and a key type's `JsonWebKeyTypeDescriptor.PrivateMembers` adds its own.

Four records govern a secret that the model would hold:

- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — decision 9 keeps a secret held in a field in NCode.Buffers' `Secret<T>`, which pins it, zeroes it on dispose and
  prints `[REDACTED]`, and its Consequences list `JsonWebKey` among the types that break that rule while it holds a
  private key's members;
  [ADR-1572](1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md)
  decision 4 leaves `JsonWebKey` the one type of that list that still breaks it. A `JsonElement` and a `string` keep
  their own copy of what they hold, in memory that is neither pinned nor zeroed
  ([project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
  decisions 5 and 6).
- [Project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  decision 2 keeps a secret out of every log entry, exception message and `ToString` result: a log names which key, not
  the key. A type's `ToString` is what a log entry, an exception message and a debugger show when they print it, so a
  text form that prints a key's members prints every private member the key holds.
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — keeps a secret key's private material encrypted in memory behind the key model's `ISecretKeyMaterialProtector`.
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — decision 1 has the key model import public material only and refuse material that carries a private key, and
  [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md) makes
  `NCode.Jose.Secrets.Abstractions` and `NCode.Jose.Secrets` that key model.

At `origin/main` `a52d0e9` (read 2026-12-05), no product path needs a `JsonWebKey` that holds a private member. The key
type descriptors build public keys on export (`ExportPublicKey` of `AsymmetricSecretKeyTypeDescriptor`,
`AkpSecretKeyTypeDescriptor` and the EdDSA package's `OkpSecretKeyTypeDescriptor`), and the eight paths that build a key
from members they read refuse one that carries a private member: the JSON Web Key import of those three descriptors,
the COSE_Key converter (`DefaultCoseKeyConverter`), the `ECDH-ES` `epk` reader (`EcdhKeyManagementAlgorithm`, RFC 7518
§4.6.1.1), the DPoP proof's `jwk` (`DefaultDPoPProofService`, RFC 9449 §4.3), the SD-JWT holder key
(`DefaultSdJwtIssuer`) and the SD-JWT `cnf` key (`JwkConfirmationKeyResolver`, RFC 7800). Each resolves the key type
through `ISecretKeyTypeCatalog` before it tests the members. No product code strips the private members from a key,
none reads or writes a private key as a JSON Web Key, and nothing outside `NCode.Jwk` builds a `JsonWebKeySet`.

## Decision

**A `JsonWebKey` holds only public members: every way of building one refuses members that carry a private one, so the
model holds no secret and keeps nothing in a `Secret<T>`. A private key stays in the key model.**

1. **Building a key refuses a private member.** Every `JsonWebKey` constructor and `JsonWebKey.Parse` throw
   `ArgumentException` when the members carry a standard private name (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` or
   `priv`) or, for a key built with a descriptor, one of the descriptor's `PrivateMembers`, and reading a key through
   `System.Text.Json` fails the same way. The message names the member, never its value. The test is ADR-1119
   decision 8's fail-closed rule, applied once, when the key is built.
2. **One screen for members not yet built into a key.**
   `public static bool ContainsPrivateKeyMaterial(JsonElement element, JsonWebKeyTypeDescriptor? keyTypeDescriptor)` on
   `JsonWebKey` applies that test to a JSON object, the standard names always and the descriptor's members when one is
   given. A caller that maps a private key to an error of its own, such as the DPoP proof's or the COSE_Key converter's,
   screens the members with it and builds the key after. It is the only form of the test: a built key holds no private
   member, so it has no member that reports or strips one. ADR-1119 rejects descriptor-taking overloads because a key
   that crosses a boundary loses its rules; the screen runs where the caller has just resolved the descriptor, and the
   key it lets through needs no rules to stay public.
3. **A set that carries a private key is refused whole.** `JsonWebKeySet`'s constructors from a `JsonElement`, its
   `Parse` overloads and its converter throw `ArgumentException` when a key carries a private member under the
   descriptor it is read with. A key whose `kty` is missing, not a string or empty is still skipped (ADR-1119
   decision 11): that key is malformed, while a private key is disclosed, and refusing the set keeps no part of it and
   shows the publisher's error instead of dropping one key without a trace.
4. **A key's text form names the key, not its members.** `JsonWebKey.ToString()` returns the key's `kty` and, when it
   has one, its `kid`; `JsonWebKeySet.ToString()` returns the number of keys and each key's text form. `ToJsonString()`,
   `AsElement()` and the converters are the serialization. A log, an exception message and a debugger then show which
   key, as project-template ADR-0146 decision 2 asks, even for a key of a contributed type built without its descriptor
   (decision 6).
5. **The model's rentals are not sensitive.** The buffers `NCode.Jwk` rents to write a key or a set, in
   `JsonWebKey.WithKeyId` and `JsonWebKeySet.ToJsonString`, are rented with `isSensitive: false` (ADR-1567 decision 3),
   because what they hold is public.
6. **A key built without a descriptor is screened by the standard names.** For a `kty` that is not standard, a key
   built without its descriptor cannot tell the type's private members from its public ones. Building it again with
   the descriptor applies the whole test, as every product path that resolves a key type through
   `ISecretKeyTypeCatalog` does, and a set of contributed key types is read with their descriptors (ADR-1119
   decision 10).
7. **A private key in JSON Web Key form belongs to the key model.** Reading or writing a private key as a JSON Web Key
   is a key-model operation: a key type descriptor would decode the private members straight into the material
   `ISecretKeyMaterialProtector` protects (ADR-1540), never through `JsonWebKey`. The key model imports public material
   only (ADR-1560 decision 1), and an operation that imports or exports a private key takes a record of its own.
8. **ADR-1567 and ADR-1572 amended.** `JsonWebKey`, the one type ADR-1572 decision 4 leaves among those ADR-1567's
   Consequences name as holding key material outside a `Secret<T>`, leaves them too: it holds no key material, so
   ADR-1567 decision 9 holds for it, and no type those Consequences name remains.

This record amends ADR-1119 decisions 3, 8 and 11 as decisions 1 to 3 say, and ADR-1567's Consequences and ADR-1572
decision 4 and its Consequences as decision 8 says. ADR-1119 decision 2 holds: the element that backs a key holds
only public members.

## Options considered

| Force | Keep private members in the `JsonElement` | Hold them in a `Secret<T>` inside `JsonWebKey` | A separate private-key type | Hold only public members (chosen) |
| --- | --- | --- | --- | --- |
| ADR-1567 decision 9, project-template ADR-0156 decisions 5 to 7 | Broken | Met for the model's own copy; the `string` or `JsonElement` the members arrive in is an unpinned copy already, and `ToJsonString` and `AsElement` write them back into one | Met in the new type, with the same copies at its input and output | Met: the model holds no secret |
| Project-template ADR-0146 decision 2 (text form) | Broken while `ToString` prints the members | Met for the members it hides | Met for the new type | Met (decision 4) |
| ADR-1540 (one home, encrypted) | A second, plaintext home for a private key | A second home, plaintext in a pinned buffer | A second home, plaintext in a pinned buffer | One home: the key model |
| Ownership | Immutable, nothing to dispose | `JsonWebKey` becomes `IDisposable`, and `ExportedPublicKey.Jwk`, `DPoPProof.PublicKey`, `SdJwtIssuanceOptions.HolderKey` and `JsonWebKeySet.Keys` must own its disposal | A new disposable type; `JsonWebKey` must still refuse private members, so it carries this option's change as well | Immutable, nothing to dispose |
| Product callers that need a private key as a JSON Web Key | None | None | None | None |
| Change | ADR-1567 keeps listing `JsonWebKey` | `JsonWebKey`, `JsonWebKeySet`, both converters, the four holders, the eight callers and their tests | The chosen option's change, plus a new public type, its `PublicAPI` entries and its tests | `JsonWebKey.cs`, `JsonWebKeySet.cs`, `PublicAPI.Unshipped.txt` and `README.md` of `NCode.Jwk`, the eight callers and seven test files, about 19 files |
| Cost at run time | None | A pinned rental per private member per key | A pinned rental per private member per key | One scan of the members when a key is built, which every product path runs already |

- **Keep private members in the `JsonElement`, and record why.** Rejected: it leaves the model breaking ADR-1567
  decision 9 and ADR-0146 decision 2 for a capability no product path uses, and a key that holds a secret is one
  `ToString`, log or serialization away from disclosing it.
- **Hold private members in a `Secret<T>` inside `JsonWebKey`.** Rejected: the members reach the model as a `string`
  or a `JsonElement`, so their unzeroed copies exist before the model can protect them, and every serialization writes
  them back into one. It makes an immutable wire model disposable for every holder, and it gives a private key a second,
  weaker home beside the key model's encrypted one (ADR-1540).
- **A separate private-key type beside a public `JsonWebKey`.** Rejected: the public type must refuse private members
  in any case, which is the chosen option, and the private type adds public surface and a second home for private keys
  with no caller. Decision 7 says where such an operation goes when one is needed.
- **Hold only public members (chosen).** It turns the screen that every product path runs into the model's invariant,
  so no key the model holds, prints or writes carries a secret, and the one home for private keys stays the key model.

## Consequences

- `JsonWebKey` holds no secret, so ADR-1567 decision 9 holds for it, and no type ADR-1567's Consequences name breaks
  that rule (decision 8); the statuses of ADR-1119, ADR-1567 and ADR-1572 name this record as amending them.
- A key or a set printed in a log entry, an exception message or a debugger shows its `kty` and `kid`, never its
  members.
- Members that carry a private one fail wherever a key is built from them, and the product paths that report their own
  error keep it by screening first (decision 2).
- An `oct` key holds only its metadata (`kty`, `kid`, `alg`, `use` and `key_ops`), since its key value `k` is private,
  so `ComputeThumbprint` refuses it for its missing `k`.
- A verifier that reads a set carrying a private key verifies nothing from that set until its publisher removes the
  key.
- Text passed to `JsonWebKey.Parse` or `JsonWebKeySet.Parse` that carries a private member is parsed before it is
  refused, so the parse leaves copies the model does not zero; the caller's text is such a copy already, and a private
  key belongs in the key model.
- An application that keeps private keys as JSON Web Keys cannot read them through `NCode.Jwk`; decision 7 says where
  that operation goes.
- The decision holds while no product path needs a private key as a JSON Web Key; a need for one is met in the key
  model, never by giving `JsonWebKey` a secret.
- Smell: a `JsonWebKey` constructor, member or overload that accepts, reports or strips a private member; a
  `Secret<T>` in `NCode.Jwk`; a key's members in a log entry or an exception message.

## References

- [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md) — the
  JWK package, amended here
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — decision 9, a secret in a field is a `Secret<T>`, and its Consequences, amended here
- [ADR-1572](1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md):
  A generated symmetric key is revealed once as base64url text in a Secret that its caller disposes
  — the other two types ADR-1567's Consequences name, held in a `Secret<T>`, and its decision 4 and Consequences,
  amended here
- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — private material encrypted in memory
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
  — public-only import
- [ADR-1562](1562-the-key-model-is-the-package-pair-ncode-jose-secrets-abstractions-and-ncode-jose-secrets.md) — the
  key model's packages
- [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  — secrets out of logs and `ToString`
- [project-template ADR-0156](project-template/0156-byte-arrays-are-the-exception-and-secrets-live-in-pinned-pooled-buffers.md)
  — secrets in pinned, pooled buffers
- RFC 7517 Appendices A.2 and A.3 — private and symmetric keys as JSON Web Keys
- RFC 7518 §4.6.1.1, RFC 7800 and RFC 9449 §4.3 — public keys a token or proof carries
- `src/NCode.Jwk/JsonWebKey.cs`, `src/NCode.Jwk/JsonWebKeySet.cs`
- `src/NCode.Cose/Keys/DefaultCoseKeyConverter.cs`, `src/NCode.Jose.EdDsa/KeyTypes/OkpSecretKeyTypeDescriptor.cs`,
  [NCodeGroup/Secrets `src/NCode.Secrets/KeyTypes/AkpSecretKeyTypeDescriptor.cs`](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/src/NCode.Secrets/KeyTypes/AkpSecretKeyTypeDescriptor.cs),
  [NCodeGroup/Secrets `src/NCode.Secrets/KeyTypes/AsymmetricSecretKeyTypeDescriptor.cs`](https://github.com/NCodeGroup/Secrets/blob/v0.1.0/src/NCode.Secrets/KeyTypes/AsymmetricSecretKeyTypeDescriptor.cs),
  `src/NCode.Jose/Algorithms/KeyManagement/EcdhKeyManagementAlgorithm.cs`,
  `src/NCode.Jose/DPoP/DefaultDPoPProofService.cs`,
  `src/NCode.Jwt.SdJwt/Issuance/DefaultSdJwtIssuer.cs`, `src/NCode.Jwt.SdJwt/Verification/JwkConfirmationKeyResolver.cs`
  — the eight paths that refuse a private key
- [#34](https://github.com/NCodeGroup/Jose/issues/34) (this decision)
