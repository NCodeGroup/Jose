# 1668. One type of NCode.Jose.Abstractions builds every x5c and x5chain to the caller's own trust anchors and states the rule their policy obeys

- **Status:** Accepted (amended by 1683)
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1654

## Context

`CoseCertificateResolver` in `NCode.Cose` builds a COSE layer's `x5chain` with copies of the caller's `X509ChainPolicy`
([ADR-1654](1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md)
decision 3), and `DefaultX509ChainKeyResolver` in `NCode.Jwt.SdJwt` builds a JWT's `x5c` with a policy it makes from
the caller's anchors
([ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md)
decision 3). Both need one build: custom root trust over the caller's anchors alone, the sender's other certificates
as the extra store, no download, and revocation checked only once a first build has reached an anchor. A copy of it in
each package can change while the other stays as it was, and a key resolver of the caller's own
([ADR-1664](1664-a-jwt-whose-key-comes-from-an-x5c-chain-has-its-iss-bound-to-the-certificate-by-a-requirement-of-the-jwt-validator.md)
decision 1) needs it too. ADR-1654 decision 3 puts the rule the policy obeys in `NCode.Cose.Abstractions`, which
`NCode.Jwt.SdJwt` doesn't reference. Both packages reference `NCode.Jose.Abstractions`, which may hold the pure checks
and builders over the BCL that every implementation applies
([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
decision 1).

## Decision

**The public static class `X509AnchoredChain` of `NCode.Jose.Abstractions`, in the namespace
`NCode.Jose.Certificates`, holds the rule a chain policy obeys and the one build of a sender's certificates to the
caller's anchors; every package calls it, and none keeps a copy.**

1. **The rule.** `ThrowIfUnsafe(policy, paramName)` is ADR-1654 decision 3's rule, unchanged.
2. **Amends ADR-1654 decision 3.** The rule's one public home is `X509AnchoredChain.ThrowIfUnsafe`, which the
   serializer and the CWT validator call before the message is read.
3. **The build.** `TryBuild(certificates, policy, verificationTime, cancellationToken)` applies the rule, then builds
   the first certificate's chain with copies of the policy at `verificationTime`, the other certificates in the extra
   store and downloads disabled: first with no revocation check, then, only when that build reached an anchor and the
   policy asks for it, with the policy's revocation checking. It answers `false` for a chain that doesn't reach an
   anchor, observes the token before each build, and disposes the chain's elements, never the caller's certificates.
4. **The callers.** The COSE resolver passes the caller's policy and maps `false` to `untrusted_certificate`. The `x5c`
   resolver passes custom root trust over the caller's anchors with the caller's revocation mode, maps `false` to
   `invalid_certificate`, and refuses an empty list of anchors with an `ArgumentException` before it reads the header,
   as ADR-1652 decision 3 says. Each keeps its own header reading, failure codes and key checks.
5. **Public.** A key resolver of the caller's own builds a chain the way the product's do, so the class is part of the
   public surface, not a type public only so the product's packages can share it.

## Options considered

- **(a) A copy in each package, kept alike by review.** Rejected: nothing fails when one copy changes.
- **(b) A service interface resolved from DI, with a default in `NCode.Jose`.** Rejected: a registration could
  replace the build with one that skips the anchors, and the COSE resolver is a static step of the serializer.
- **(c) A foundation package of its own.** Rejected: a package and its release for one class.
- **(d) A forwarder left in `NCode.Cose.Abstractions`.** Rejected: two public entry points to one rule.
- **(e) `X509AnchoredChain` in `NCode.Jose.Abstractions` (chosen).** A check over the BCL's `X509Chain` with no
  state, service, logging or transport of its own: it reaches the network only when the caller's policy asks the
  platform to check revocation, after the chain has reached the caller's anchors.

## Consequences

- A change to how a sender's chain is built is one change, tested once, and every caller takes it.
- Smell: code outside `X509AnchoredChain` that builds an `X509Chain` of a sender's certificates, or a second
  implementation of the rule.

## References

- [ADR-1654](1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md):
  A COSE signer's x5chain supplies its key only once the caller's X509ChainPolicy builds it to the caller's own trust
  anchors
  — the COSE `x5chain` mechanism, which this record amends
- [ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md):
  An SD-JWT VC issuer's key comes from an x5c chain to a stated trust anchor or from its JWT VC Issuer Metadata through
  NCode.Jose.Discovery
  and
  [ADR-1664](1664-a-jwt-whose-key-comes-from-an-x5c-chain-has-its-iss-bound-to-the-certificate-by-a-requirement-of-the-jwt-validator.md)
  — the `x5c` mechanism
- `src/NCode.Jose.Abstractions/Certificates/X509AnchoredChain.cs`
- [#238](https://github.com/NCodeGroup/Jose/issues/238) (this decision)
