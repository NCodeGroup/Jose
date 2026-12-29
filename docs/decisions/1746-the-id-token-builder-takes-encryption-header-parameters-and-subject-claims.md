# 1746. The ID token builder takes encryption header parameters and subject claims

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1685, 1718

## Context

[ADR-1718](1718-an-id-token-and-a-signed-userinfo-response-are-built-by-their-own-encoding-builders.md) gives the ID
token its own builder, `IdTokenBuilder`, whose `ExtraPayloadClaims` must not hold a claim the builder writes or has
a property for. [ADR-1685](1685-the-token-profile-builders-share-a-base-that-takes-the-encoders-signature-header-and-status-settings.md)
decision 2 gives no builder encryption header parameters, and
[ADR-1729](1729-the-access-token-builder-takes-the-callers-token-type-not-before-time-header-parameters-and-subject-claims.md)
gives `AccessTokenBuilder` both `ExtraEncryptionHeaderClaims` and `SubjectClaims`. An OpenID provider that maps the
End-User's claims to `Claim` values, and sets parameters of an encrypted ID token's encryption header, copies the
built `JwtIssuanceParameters` member by member to add them.

## Decision

**`IdTokenBuilder` takes `ExtraEncryptionHeaderClaims` and `SubjectClaims`, as `AccessTokenBuilder` does.**

1. **The header parameters.** `ExtraEncryptionHeaderClaims` adds parameters to the encryption header, copied in
   their order. The issuer ignores them when `EncryptionCredentials` is `null`.
2. **The subject claims.** `SubjectClaims` takes `Claim` values, which the issuer writes as `JwtEncodingParameters`
   does, two of one type as a JSON array. Setting it throws `ArgumentException` for a null claim. An
   `ExtraPayloadClaims` entry replaces a subject claim of the same name.
3. **The claims the builder writes.** `Build()` throws `InvalidOperationException`, naming the claim, when the
   subject claims hold a claim that `ExtraPayloadClaims` must not hold: `iss`, `sub`, `aud`, `iat`, `nbf`, `exp`,
   `nonce`, `auth_time`, `acr`, `amr`, `azp`, `sid`, `at_hash` or `c_hash`, whether its property is set or not, or
   `status` while `StatusListReference` is set.

This amends ADR-1685 decision 2 for `IdTokenBuilder`, whose caller sets `ExtraEncryptionHeaderClaims`, and
ADR-1718 decision 4, whose rule for `ExtraPayloadClaims` also holds for `SubjectClaims`.

## Options considered

- **The access token builder's two properties, under the ID token builder's rule (chosen).** A caller passes the
  same values to both builders, and each of the ID token builder's claim inputs refuses the same names.
- **The access token builder's rule, which refuses a property's claim only while the property is set.** It would
  give the ID token builder two rules, one for each claim input.
- **No change.** Each provider copies the built parameters member by member, and checks the subject claims itself.

## Consequences

- A provider builds an ID token from the `Claim` values its claim mapping produces, and gets the same JSON arrays as
  in its access tokens.
- A subject claim named `amr` or `acr` throws even when `AuthenticationMethods` or `AuthenticationContextClass` is
  unset: the caller sets the property instead.

## References

- [ADR-1685](1685-the-token-profile-builders-share-a-base-that-takes-the-encoders-signature-header-and-status-settings.md),
  *The token profile builders share a base that takes the encoder's signature header and status settings*, which
  this record amends.
- [ADR-1718](1718-an-id-token-and-a-signed-userinfo-response-are-built-by-their-own-encoding-builders.md), *An ID
  token and a signed UserInfo response are built by their own encoding builders*, which this record amends.
- [ADR-1729](1729-the-access-token-builder-takes-the-callers-token-type-not-before-time-header-parameters-and-subject-claims.md),
  *The access token builder takes the caller's token type, not-before time, header parameters and subject claims*.
- OpenID Connect Core 1.0 §2 and §5.1.
- [#641](https://github.com/NCodeGroup/Jose/issues/641).
