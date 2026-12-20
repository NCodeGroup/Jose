# 1648. SD-JWT VC implements draft 28 and Token Status List draft 21, and a later revision is taken by a record of its own

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group
- **Amends:** 1405

## Context

SD-JWT-based Verifiable Digital Credentials (SD-JWT VC) profile RFC 9901's Selective Disclosure JWT, and the Token
Status List lets an issuer publish the revocation and suspension status of many tokens in one signed JWT or CWT. Both
are Internet-Drafts. The IETF datatracker, read on 2026-12-13, gives:

| Draft | Revision | Published | IESG state | RFC Editor state |
| --- | --- | --- | --- | --- |
| draft-ietf-oauth-sd-jwt-vc | 28 | 2026-11-30 | RFC Ed Queue | In Progress |
| draft-ietf-oauth-status-list | 21 | 2026-06-21 | RFC Ed Queue | Blocked |

The IESG has approved both, yet neither has an RFC number, and a revision can still change a value. Their values:

- SD-JWT VC, draft 28: the issuer-signed JWT's `typ` is `dc+sd-jwt` (§2.2.1) and its media type
  `application/dc+sd-jwt` (§2.1); a KB-JWT is `kb+jwt` (RFC 9901); a `status` claim that uses a status list refers
  to a status list token in JWT form (§2.2.2.3). Its document history removes the transitional acceptance of
  `vc+sd-jwt` that earlier revisions gave.
- Token Status List, draft 21: a JWT status list token's `typ` is `statuslist+jwt` (§5.1); a CWT status list token's
  protected `type` header parameter (16, RFC 9596) is `application/statuslist+cwt` or a CoAP Content-Format number
  that §14.8 leaves `TBD`; the media types are `application/statuslist+jwt` and `application/statuslist+cwt` (§8.1);
  and the CWT claim keys of `status`, `status_list` and `ttl` are `TBD`, with the requested values 65535, 65533 and
  65534 (§14.3.1), which the draft's examples use.

ADR-1405 decision 8 makes `SdJwtProfiles.SdJwtVc` protect `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity` and
`status`, which a disclosure may never carry. Draft 28 §2.2.2.3 adds `aka_vcts`, an array of further types of the
credential (§2.2.2.2), to those claims.

## Decision

**The SD-JWT VC profile implements draft-ietf-oauth-sd-jwt-vc-28 and the Token Status List
draft-ietf-oauth-status-list-21, with exactly the values above; a later revision, or the RFC, is taken by a plan that
changes the code and records the change, and no two revisions are served side by side.**

1. **The revisions.** Code, tests and documentation cite these two revisions by name, and a section number in a
   comment or a record is one of theirs.
2. **The `typ` values.** The SD-JWT VC profile writes and accepts `dc+sd-jwt` alone, as ADR-1405 decides, and its
   KB-JWT is `kb+jwt`. A JWT status list token is `statuslist+jwt`, matched by RFC 7515 §4.1.9 as ADR-1645 decision 1
   matches a profile's type. A CWT status list token carries `application/statuslist+cwt` as text, compared as
   ADR-1410 decision 7 compares a CWT's type; a CoAP Content-Format number is neither written nor accepted while the
   draft leaves it unassigned.
3. **The CWT claim keys.** `status` is 65535, `status_list` 65533 and `ttl` 65534, the requested values.
4. **Amends ADR-1405 decision 8.** `SdJwtProfiles.SdJwtVc` also protects `aka_vcts`, so its protected claims are
   `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` and `status`. The rest of ADR-1405 holds.
5. **A later revision.** A plan reads each later revision's document history against these records and ADR-1405. A
   revision that changes no value and no rule the code implements changes nothing. One that does is taken by one
   plan, which changes the code and its tests and adds a record that amends or supersedes this one, naming the
   revision. When a draft becomes an RFC, a record names the RFC in its place, and an IANA assignment that differs
   from a requested value above changes the code in that plan.

## Options considered

- **(a) Wait for the RFCs.** Rejected: both wait in the RFC Editor queue with no date, for values unlikely to change.
- **(b) Follow each revision with no record.** Rejected: a revision can change a `typ` or a claim rule unreviewed.
- **(c) Serve several revisions, such as `vc+sd-jwt` beside `dc+sd-jwt`.** Rejected: each draft defines one value,
  ADR-1405 already refuses the older type, and an application that needs another builds its own `SdJwtProfile`.
- **(d) Pin one revision of each, and take a later one by a plan and a record.** Chosen: the values are fixed, cited
  and tested, and a change of the wire is a reviewed change.

## Consequences

- #147 and #148 build against these values, and their tests use the drafts' examples and the status list test
  vectors of draft 21 Appendix C.
- #147 adds `aka_vcts` to the protected claims of `SdJwtProfiles.SdJwtVc`.
- A CWT status list token typed by a CoAP Content-Format number is refused until a plan takes its assignment.
- Smell: a `typ`, media type or claim key this record doesn't list, or another revision cited with no record.

## References

- [draft-ietf-oauth-sd-jwt-vc-28](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.html) and
  [draft-ietf-oauth-status-list-21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html), with
  their [datatracker](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/)
  [pages](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/), read on 2026-12-13
- [RFC 9901](https://datatracker.ietf.org/doc/html/rfc9901), [RFC 9596](https://datatracker.ietf.org/doc/html/rfc9596)
  and [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515)
- [ADR-1405](1405-selective-disclosure-jwts-are-an-opt-in-package-that-issues-presents-and-verifies-over-the-jwt-validator.md):
  Selective Disclosure JWTs are an opt-in package that issues, presents and verifies over the JWT validator
  — the SD-JWT package and the SD-JWT VC profile
- [ADR-1410](1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md): A CWT
  is validated fail-closed, and its claims are read only after its COSE layer verifies
  — the CWT validator and its token type
- [ADR-1645](1645-each-token-profile-checks-typ-through-tokentyperequirement-and-accepts-an-untyped-token-only-where-its-specification-permits-one.md):
  Each token profile checks typ through TokenTypeRequirement, and accepts an untyped token only where its specification
  permits one
  — matching a `typ`
- `src/NCode.Jwt.SdJwt/Profiles/SdJwtProfiles.cs` and `src/NCode.Jose.Abstractions/JoseTokenTypes.cs`
- [#146](https://github.com/NCodeGroup/Jose/issues/146) (this decision)
