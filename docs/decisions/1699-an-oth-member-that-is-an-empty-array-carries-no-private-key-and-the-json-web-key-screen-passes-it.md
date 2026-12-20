# 1699. An oth member that is an empty array carries no private key, and the JSON Web Key screen passes it

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** NCode Group
- **Amends:** 1573, 1584

## Context

[ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)
decision 1 has every way of building a `JsonWebKey` refuse members that carry a standard private name, `oth` among
them, and its decision 2 makes `JsonWebKey.ContainsPrivateKeyMaterial(element, descriptor)` the one form of that test.
[ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md)
decision 3 has the catalog's screen, `IJsonWebKeyProjectionCatalog.ContainsPrivateKeyMaterial(element)` in
`NCode.Jose.Abstractions`, count a member of an element without a registered `kty` as private when its name is a
standard private name or any registered key type's private member. Both test a member's name alone, whatever its
value, under the fail-closed rule of
[ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md)
decision 8.

RFC 7518 §6.3.2.7 defines `oth` as an array of information about an RSA private key's third and subsequent primes:
"When only two primes have been used (the normal case), this parameter MUST be omitted. When three or more primes have
been used, the number of array elements MUST be the number of primes used minus two." Each element is an object whose
`r`, `d` and `t` carry a prime, its CRT exponent and its CRT coefficient, and §6.3.2 says that `oth` "MUST only be
present when more than two prime factors were used" (RFC 7518, May 2015, read 2026-12-16). An `oth` that carries
private material therefore holds at least one element, and an empty array carries none: no prime, no exponent and no
coefficient. Of the standard private members, `oth` alone takes an array; the others are base64url strings.

Microsoft.IdentityModel's `JsonWebKey`, at the version `Directory.Packages.props` pins, exposes `Oth` as a list that is
empty by default, and `System.Text.Json` with its default options writes it as `"oth":[]` in every key of a
`JsonWebKeySet`, the RSA and EC keys alike, beside `"key_ops":[]` and `"x5c":[]`
(`tests/NCode.Jose.Interop.Tests/JsonWebKeySetInteropTests.cs`, read 2026-12-16). Such a set holds no private key
material, yet under a test of the name alone `JsonWebKeySet.Parse`, `JsonSerializer.Deserialize` and the discovery key
set reader
([ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md))
refuse it whole, for the name `oth`.

## Decision

**An `oth` member whose value is an empty JSON array is no private member: the screen that ADR-1573 and ADR-1584
define passes it, and every other `oth` stays private.**

1. **The rule.** A member named `oth` whose value is a JSON array with no element carries no private key material,
   under every descriptor, standard or contributed, wherever the screen runs: `JsonWebKey.ContainsPrivateKeyMaterial`,
   every `JsonWebKey` and `JsonWebKeySet` constructor, `Parse` overload and converter, and the catalog's
   `ContainsPrivateKeyMaterial` and `TryCreateJsonWebKey`. An array with no element holds no value, whatever its
   member's name means to a key type.
2. **Every other `oth` stays private.** An `oth` whose value is an array with an element, `null`, an object, a string,
   a number or a boolean is refused, as ADR-1573 decisions 1 and 3 say. RFC 7518 gives `oth` no `null` form and no
   producer the tests read writes one, so ADR-1119 decision 8's fail-closed rule keeps it private.
3. **A key keeps the member.** A key built from members that carry `"oth":[]` holds it, as it holds each of its public
   members (ADR-1119 decision 2), and `ToJsonString()` and `AsElement()` write it back. The RFC 7638 thumbprint takes
   a key's required members alone, so the member leaves it as it is.
4. **One test, in `NCode.Jwk`.** `JsonWebKey.ContainsPrivateKeyMaterial` holds the rule, and the catalog's screen of an
   element without a registered `kty` tests each registered key type's private members through it, so the rule is
   written once. The discovery key set reader screens a set through the catalog (ADR-1617) and needs no change of its
   own.

This record amends ADR-1573 decisions 1 to 3, whose test of a private name passes an empty `oth` as decision 1 says,
and ADR-1584 decision 3, whose screen tests each registered key type's private members as decision 4 says.

## Options considered

- **Keep refusing `oth` by its name.** Rejected: the set a common producer writes with its serializer's defaults fails
  whole, for a member that holds no secret, and a caller's only way around it is a serializer contract of its own, as
  the interop tests' `OmitEmptyMembers` shows.
- **Pass an empty `oth` and an `oth` of `null`.** Rejected: no producer the tests read writes `null`, and the
  fail-closed rule keeps private a shape that no evidence asks the screen to pass.
- **Pass any private member whose value holds no data, such as `"d":""` or `"d":[]`.** Rejected: the other private
  members are base64url strings, and a malformed one is a publisher's error the screen keeps refusing; `oth` alone is
  an array that a producer writes empty.
- **Strip an empty `oth` from the key built from it.** Rejected: a key holds the members it is built from (ADR-1119
  decisions 2 and 3), and the member holds nothing to protect.
- **Pass an empty `oth` alone (chosen).** It reads the set Microsoft.IdentityModel writes with `System.Text.Json`'s
  defaults, and the screen still refuses every `oth` that can carry a prime.

## Consequences

- `JsonWebKeySet.Parse`, `JsonSerializer.Deserialize` and the discovery key set reader read a set that
  Microsoft.IdentityModel's `JsonWebKeySet` writes with `System.Text.Json`'s default options, which
  `Parse_WhenSystemTextJsonWroteTheSetWithItsDefaults_KeepsEachKeyIdAndThumbprint` in
  `tests/NCode.Jose.Interop.Tests/JsonWebKeySetInteropTests.cs` proves.
- A key that carries `"oth":[]` passes every path that screens a JSON Web Key, the DPoP proof's `jwk`, the `ECDH-ES`
  `epk`, the COSE_Key converter and the SD-JWT keys among them.
- An `oth` that lists a prime is refused, and so is a key that carries `d` or another private member beside an empty
  `oth`.
- Smell: a screen that passes an `oth` with an element or of `null`; a copy of the rule outside `JsonWebKey`.

## References

- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) — a
  JSON Web Key holds only public members, amended here
- [ADR-1584](1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md):
  The key type catalog screens a JSON Web Key element for private material, and one without a registered kty fails
  closed
  — the catalog's screen, amended here
- [ADR-1617](1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md):
  A fetched JWK Set yields only public keys through the projection catalog, and a set with a private member is refused
  — the discovery key set reader
- [ADR-1119](1119-a-di-free-jwk-package-models-keys-sets-and-thumbprints-and-key-types-register-their-rules.md) —
  decision 8, the fail-closed rule
- RFC 7518 §6.3.2 and §6.3.2.7 — the RSA private key members and `oth`
- `src/NCode.Jwk/JsonWebKey.cs`, `src/NCode.Jose.Abstractions/JsonWebKeys/JsonWebKeyProjectionCatalogExtensions.cs`
- [#364](https://github.com/NCodeGroup/Jose/issues/364) (this decision)
