# 1680. A CWT is encrypted after issuance through ICwtIssuer.Encrypt, and the CWT parameters own their collections

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1410, 1637

## Context

[RFC 8392](https://www.rfc-editor.org/rfc/rfc8392) §8, read on 2026-12-14, says a producer "normally should sign the
message and then encrypt the result", and §7.1 step 5 encrypts the tagged authenticated message. `ICwtIssuer.IssueAsync`
encrypts only the token it signs, and
[ADR-1670](1670-a-standalone-cose-countersignature-carries-tag-19-and-a-cwt-is-countersigned-and-its-countersignatures-required-through-ncode-cwt.md)
decision 4 refuses to countersign an encrypted token, so a token countersigned after issuance is encrypted only by hand.

`CwtValidationParameters` and `CwtCountersignaturePolicy` hold the caller's collections, which the validator checks
before it reads a token and reads again while it validates, so one the caller changes in between is applied unchecked.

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
   `CwtCountersignaturePolicy` is copied when it is set, and one that isn't nullable refuses `null`, so what the
   validator checks is what it applies, and parameters reused across validations are copied once.

## Options considered

- **(a) An asynchronous `EncryptAsync`.** Rejected: COSE encryption is synchronous.
- **(b) An overload per `CoseCredentials` and `CoseRecipients`.** Rejected: each `ICwtIssuer` operation takes one
  parameters type, which grows without breaking a caller.
- **(c) Tagging an untagged message before encrypting it.** Rejected: the issuer would rewrite a message it didn't
  write.
- **(d) Copying the collections in the validator on each validation.** Rejected: it allocates on every validation and
  leaves every other reader of the parameters exposed.
- **(e) The method and the copies above.** Chosen.

## Consequences

- A holder countersigns a token, then encrypts it, and a validator that names the countersigners checks the
  countersignature inside the encryption.
- Smell: an encryption layer around an encrypted token, a token encrypted before it is countersigned, or a validator
  that reads a collection its parameters didn't copy.

## References

- [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392) §7.1 and §8, read on 2026-12-14
- `src/NCode.Cwt/Issuance/DefaultCwtIssuer.cs`, `src/NCode.Cwt.Abstractions/Validation/CwtValidationParameters.cs`
- [#268](https://github.com/NCodeGroup/Jose/issues/268) and [#273](https://github.com/NCodeGroup/Jose/issues/273)
