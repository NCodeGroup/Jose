# 1718. An ID token and a signed UserInfo response are built by their own encoding builders

- **Status:** Accepted (amended by 1746)
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1643

## Context

ADR-1643 gives a token profile one validation extension method and one encoding builder. The ID token profile
validates ID tokens but has no builder, so an OpenID provider writes the claims of OpenID Connect Core §2 by hand,
`at_hash` and `c_hash` included, and a signed UserInfo response (OpenID Connect Core §5.3.2) the same way.

## Decision

**`IdTokenBuilder` and `UserInfoResponseBuilder`, in `NCode.Jwt.Profiles`, build the `JwtIssuanceParameters` of an
ID token and of a signed UserInfo response, as ADR-1643 decision 6 has the other builders do.**

1. **The ID token.** The constructor takes the signing credentials, the issuer, the client identifier, the subject,
   the issue time and the expiry. The token is typed `JWT`, its `aud` holds the client identifier and its `nbf` is
   its `iat`. `Nonce`, `AuthenticationTime`, `AuthenticationContextClass`, `AuthenticationMethods`,
   `AuthorizedParty` and `SessionId` write `nonce`, `auth_time`, `acr`, `amr`, `azp` and `sid`.
2. **The token hashes.** `AccessToken` and `AuthorizationCode` write `at_hash` and `c_hash`, the left half of the
   hash of the value with the hash function of the signing algorithm, as `ValidateIdToken` checks them.
3. **The UserInfo response.** The constructor takes the same values. It writes `iss`, `sub`, `aud`, `iat`, `nbf`
   and `exp`, and `ExtraPayloadClaims` holds the End-User's claims.
4. **The claims a builder writes.** `Build` throws `InvalidOperationException` when `ExtraPayloadClaims` holds a
   claim the builder writes. `EncryptionCredentials` encrypts either token.

This amends ADR-1643, whose ID token profile had a validation method and no builder.

## Options considered

- **Two builders (chosen).** Each writes the claims its specification requires, and the hashes match the validator.
- **One builder for both.** The UserInfo response carries none of the ID token's authentication claims.
- **No builder.** Each provider computes the hashes itself.

## Consequences

- An ID token built and validated with Jose carries matching `at_hash` and `c_hash`.
- The builders write `aud` as the client identifier alone; a token for several audiences sets them with the issuer's
  parameters.

## References

- [ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md),
  which this record amends.
- OpenID Connect Core 1.0 §2, §3.1.3.6, §3.3.2.11 and §5.3.2.
- [#514](https://github.com/NCodeGroup/Jose/issues/514).
