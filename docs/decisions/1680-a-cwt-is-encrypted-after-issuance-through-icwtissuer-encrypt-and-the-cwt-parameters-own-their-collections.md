# 1680. A CWT is encrypted after issuance through ICwtIssuer.Encrypt, and the CWT parameters own their collections

- **Status:** Accepted (amended by 1683)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1410, 1637

## Context

[RFC 8392](https://www.rfc-editor.org/rfc/rfc8392) §8, read on 2026-12-14, says a producer "normally should sign the
message and then encrypt the result", and §7.1 step 5 encrypts the tagged authenticated message. A holder countersigns
a token after `ICwtIssuer.IssueAsync` issues it, and
[ADR-1670](1670-a-standalone-cose-countersignature-carries-tag-19-and-a-cwt-is-countersigned-and-its-countersignatures-required-through-ncode-cwt.md)
decision 4 refuses to countersign an encrypted token, whose countersignature would cover the ciphertext, so a token
that is countersigned and kept private is encrypted after its countersignature, apart from its issuance.

The CWT validator checks the collections of `CwtValidationParameters` and `CwtCountersignaturePolicy` before it reads
a token and reads them again while it validates, and a caller can still hold and change a collection it gave them,
even during a validation, so what the validator applies is what it checked only when no caller can change them.

## Decision

**`ICwtIssuer.Encrypt` encrypts an issued token, and the CWT validation parameters copy each collection when it is
set.**

1. **Encrypting an issued CWT.** `Encrypt(token, CwtEncryptionParameters)` encloses the token's tagged authenticated
   message in a `COSE_Encrypt0` with `Credentials` or a `COSE_Encrypt` with `Recipients`, exactly one, and keeps the
   CWT tag when the token carries it. It verifies nothing, and `IssueAsync` encrypts through the same code.
2. **What it refuses.** An encrypted token is an `ArgumentException`, since the validator reads one authenticated
   message inside one encryption layer
   ([ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md)
   decision 2), and an untagged message a `CoseException` with `untagged_message`, since the validator reads the
   enclosed message only under its tag.
3. **No external data.** The encryption is bound to no external additional authenticated data: the validator decrypts
   with none.
4. **Synchronous.** `Encrypt` returns `byte[]`, as `ICoseSerializer.EncodeEncrypt0` and `EncodeEncrypt` do.
5. **Telemetry.** `ncode.cwt.encrypt.duration` and its span `ncode.cwt.encrypt` join the table of
   [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
   decision 1, with the content encryption algorithm.
6. **The parameters own their collections.** Each collection of `CwtValidationParameters` and
   `CwtCountersignaturePolicy` is copied into an `ImmutableArray<T>` when it is set, and one that isn't nullable
   refuses `null`, so what the validator checks is what it applies, and parameters reused across validations are
   copied once. Each property keeps its read-only interface type, which is also the type a caller sets it with.

## Options considered

- **(a) An asynchronous `EncryptAsync`.** Rejected: COSE encryption is synchronous.
- **(b) An overload per `CoseCredentials` and `CoseRecipients`.** Rejected: each `ICwtIssuer` operation takes one
  parameters type, which grows without breaking a caller.
- **(c) Tagging an untagged message before encrypting it.** Rejected: the issuer would rewrite a message it didn't
  write.
- **(d) Copying the collections in the validator on each validation.** Rejected: it allocates on every validation and
  leaves every other reader of the parameters exposed.
- **(e) Typing the properties `ImmutableArray<T>` or `FrozenSet<T>`.** Rejected: an `init` property's type is also the
  type a caller sets it with, so a caller holding a list would convert it first, and the copy behind the read-only
  interface is immutable either way.
- **(f) Copying into a `FrozenSet<T>`.** Rejected: the lists are short and read once a validation, so parameters built
  for one validation would pay for a frozen set's construction and gain no faster lookup.
- **(g) The method and the copies above.** Chosen.

## Consequences

- A holder countersigns a token, then encrypts it, and a validator that names the countersigners checks the
  countersignature inside the encryption.
- Smell: an encryption layer around an encrypted token, a token encrypted before it is countersigned, or a validator
  that reads a collection its parameters didn't copy.

## References

- [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392) §7.1 and §8, read on 2026-12-14
- `src/NCode.Cwt/Issuance/DefaultCwtIssuer.cs`, `src/NCode.Cwt.Abstractions/Validation/CwtValidationParameters.cs`
- [#268](https://github.com/NCodeGroup/Jose/issues/268) and [#273](https://github.com/NCodeGroup/Jose/issues/273)
