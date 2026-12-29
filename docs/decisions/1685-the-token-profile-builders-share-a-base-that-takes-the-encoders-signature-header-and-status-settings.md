# 1685. The token profile builders share a base that takes the encoder's signature header and status settings

- **Status:** Accepted (amended by 1686, 1729, 1746)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1643

## Context

[ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md)
decision 6 makes each profile's builder a sealed class whose settable properties take the optional claims and the
encryption credentials, and whose `Build()` returns `init`-only `JwtEncodingParameters`. The encoder also takes
`AddKeyIdHeader`, `IncludeCertificateChain`
([ADR-1681](1681-the-jose-serializer-writes-a-jwss-x5c-from-its-signing-keys-certificates-when-the-signatures-options-ask.md)),
`ExtraSignatureHeaderClaims` and `StatusListReference`, which no builder passes, so a request object signed under an
`x5c` chain, as OpenID4VP's X.509 client identifier schemes ask, or an access token that references a status list
needs hand-built parameters, which lose what the builder checks.

## Decision

**Each builder derives from one abstract `JwtProfileBuilder`, which takes what the encoder writes for any profile.**

1. **The base.** `JwtProfileBuilder` in `NCode.Jwt.Profiles` has a `private protected` constructor, so only the
   library's builders derive from it, and an abstract `Build()`. Its `AddKeyIdHeader` (`true` by default),
   `IncludeCertificateChain`, `ExtraSignatureHeaderClaims` and `StatusListReference` pass to the
   `JwtEncodingParameters` property of the same name.
2. **Which settings.** The signature header's `kid`, `x5c` and other parameters, such as `x5t#S256`, and the
   `status` claim. Each builder keeps its own `EncryptionCredentials`, since the status list token is signed only,
   and none takes `ExtraEncryptionHeaderClaims`: the encoder writes each JWE header member a profile needs.
   `TokenType`, `EnsureTokenLifetime` and the registered claims stay the profile's.
3. **The status claim.** While `StatusListReference` is set, `Build()` throws `InvalidOperationException` when the
   claims it writes from the caller's extra claims or parameters hold `status`, as the SD-JWT and CWT issuers refuse
   a `status` beside their reference. Without a reference, such a claim is written as given.
4. **The header claims.** `ExtraSignatureHeaderClaims` is copied into an `ImmutableDictionary<string, object>` when
   set, as
   [ADR-1683](1683-the-cose-and-cwt-parameters-and-options-own-their-collections-and-an-anchored-chain-builds-from-the-policy-it-checks.md)
   decision 2 copies a dictionary.
5. **Amends ADR-1643 decision 6.** A builder is a sealed class that derives from `JwtProfileBuilder`.

## Options considered

- **(a) The two settings on each of the eight builders.** Rejected: sixteen copies, and eight more per setting.
- **(b) `JwtEncodingParameters` as a record, changed with `with`.** Rejected: a `with` changes the profile's `typ`,
  claims and lifetime as easily as its header.
- **(c) Every `JwtEncodingParameters` setting on the base.** Rejected: the status list token is never encrypted.
- **(d) A base with the settings any profile's signature and payload carry.** Chosen.

## Consequences

- A token of any profile signed under an `x5c` chain, or that references a status list, comes from its builder, and
  a setting every profile can carry is added to the base once.
- Smell: a builder that doesn't derive from `JwtProfileBuilder`, or a `Build()` that drops one of its settings.

## References

- ADR-1643 (amended), ADR-1681, ADR-1683 and `src/NCode.Jwt.Abstractions/Profiles/JwtProfileBuilder.cs`
- [#295](https://github.com/NCodeGroup/Jose/issues/295) (this decision)
