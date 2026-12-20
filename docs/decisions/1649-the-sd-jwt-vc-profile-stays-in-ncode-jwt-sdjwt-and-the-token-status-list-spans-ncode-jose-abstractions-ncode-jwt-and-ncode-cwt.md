# 1649. The SD-JWT VC profile stays in NCode.Jwt.SdJwt, and the Token Status List spans NCode.Jose.Abstractions, NCode.Jwt and NCode.Cwt

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

[ADR-1648](1648-sd-jwt-vc-implements-draft-28-and-token-status-list-draft-21-and-a-later-revision-is-taken-by-a-record-of-its-own.md)
pins the SD-JWT VC and Token Status List drafts. `NCode.Jwt.SdJwt` holds SD-JWT and the SD-JWT VC profile as data,
`SdJwtProfiles.SdJwtVc`, and references the JOSE, JWT and Secrets abstractions and no implementation package
(ADR-1405 decisions 1 and 8).

A status list has a core that no token form changes, the statuses packed into bytes, their ZLIB compression and the
status values (draft 21 §4.1 and §7), and two token forms: a JSON `status_list` claim in a JWT (§4.2, §5.1) and a
CBOR one in a CWT (§4.3, §5.2). A referenced token, a JWT or a CWT of any kind, names its list in
`status.status_list`, by `idx` and `uri` (§6.2, §6.3).

`NCode.Jwt.Abstractions` and, through `NCode.Cose.Abstractions`, `NCode.Cwt.Abstractions` reference
`NCode.Jose.Abstractions`, which holds `IReplayCache` for both families (ADR-1628 decision 1). The token profiles
live in the NCode.Jwt pair, entry points in `NCode.Jwt.Profiles` and requirements in `NCode.Jwt.Validation`
(ADR-1642); a JWT status list token is such a profile. Contracts, data, pure checks and builders go in
`.Abstractions`, and an implementation references only abstractions (ADR-1557).

## Decision

**No package of its own: the SD-JWT VC profile's additions are in `NCode.Jwt.SdJwt`; the status list's
format-neutral core is in `NCode.Jose.Abstractions`, namespace `NCode.Jose.StatusLists`; its JWT form is a token
profile of the NCode.Jwt pair; and its CWT form is in the NCode.Cwt pair, namespace `NCode.Cwt.StatusLists`.**

1. **SD-JWT VC.** The profile's rules, the `x5c` key resolver ADR-1652 decides and the integrity check ADR-1653
   decides are in `NCode.Jwt.SdJwt`, namespaces `NCode.Jwt.SdJwt.Profiles` and `NCode.Jwt.SdJwt.Verification`, and
   the package's references stay as they are.
2. **The core.** `NCode.Jose.Abstractions`, folder `StatusLists/`, namespace `NCode.Jose.StatusLists`, holds
   `TokenStatusList` (the bits per token, the status at an index, and the compression and bounded decompression of
   ADR-1650), `TokenStatuses` (the status values), `StatusListReference` (`idx` and `uri`) and
   `IStatusListTokenResolver` (ADR-1651). They are data and pure checks over `ZLibStream` of
   `System.IO.Compression`, which the shared framework holds, so no package reference is added.
3. **The JWT form.** `NCode.Jwt.Abstractions` holds `StatusListTokenBuilder` and the validation method
   `ValidateStatusListToken` in `NCode.Jwt.Profiles` (ADR-1643 decision 1), `TokenStatusRequirement` in
   `NCode.Jwt.Validation`, and their codes in `JwtValidationFailureCodes`; `NCode.Jwt` holds their handlers, which
   `AddJwtLibrary()` registers.
4. **The CWT form.** `NCode.Cwt.Abstractions` holds the contracts that issue and read a CWT status list token, and
   their codes in `CwtValidationFailureCodes`; `NCode.Cwt` implements them over `ICwtIssuer` and `ICwtValidator`, and
   `AddCwtLibrary()` registers them.
5. **No telemetry of its own.** Reading a status list token is a JWT or CWT validation, which `ncode.jwt.validate`
   or `ncode.cwt.validate` records; no meter, instrument or span is added (ADR-1637 decision 8).

## Options considered

- **(a) A package pair of its own, such as `NCode.Jose.StatusLists`.** Rejected: referencing both token families, it
  would bring the COSE family and `System.Formats.Cbor` to a JWT-only host, need one more registration call, and take
  the JWT requirement out of the pair ADR-1642 gives every requirement.
- **(b) The whole status list in each of the NCode.Jwt and NCode.Cwt pairs.** Rejected: two copies of the bit packing
  and of the decompression limit would drift, and draft 21 §11.1 names a misread bit or byte index as the format's
  main risk.
- **(c) The status list in `NCode.Jwt.SdJwt`.** Rejected: any JWT or CWT may refer to a status list (draft 21 §6.2
  and §6.3), not only an SD-JWT VC.
- **(d) A package of its own for SD-JWT VC.** Rejected, as ADR-1405 rejects a separate SD-JWT VC service pair: the
  profile adds rules to the format.
- **(e) The core in the abstractions both forms reference, and each form beside its token's validator.** Chosen: one
  copy of the core, and each form registered by the call a host already makes.

## Consequences

- A host that validates JWTs checks a status with `AddJwtLibrary()` alone, and a host that validates CWTs reads a
  CWT status list token with `AddCwtLibrary()` alone.
- The SD-JWT verifier checks a status through the JWT requirement on the issuer-signed JWT's parameters (ADR-1651),
  so `NCode.Jwt.SdJwt` takes no other reference.
- Five packages grow by the status list types, which their public API files, the API map and their readmes list.
- Smell: a status list type outside these namespaces, a second copy of the bit packing, or a package referenced only
  for status lists.

## References

- [ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md):
  Selective Disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator
  — the SD-JWT package
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — abstractions and implementation pairs
- [ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md):
  A replay cache adds a key with an expiry only if it is absent, in one atomic call, and its in-memory default is
  bounded
  — a shared contract in `NCode.Jose.Abstractions`
- [ADR-1642](1642-the-token-profiles-live-in-the-ncode-jwt-package-pair-their-entry-points-in-the-namespace-ncode-jwt-profiles.md):
  The token profiles live in the NCode.Jwt package pair, their entry points in the namespace NCode.Jwt.Profiles
  and
  [ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md)
  — where a token profile lives and its shape
- [#146](https://github.com/NCodeGroup/Jose/issues/146) (this decision)
