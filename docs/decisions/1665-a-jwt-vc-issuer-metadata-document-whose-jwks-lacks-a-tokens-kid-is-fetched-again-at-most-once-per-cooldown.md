# 1665. A JWT VC Issuer Metadata document whose jwks lacks a token's kid is fetched again at most once per cooldown

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1616

## Context

[ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)
decision 3 refreshes a key set once per `RefreshCooldown`, 30 seconds, when a token names a `kid` no cached key
carries, so a key a signer rotates in verifies its first token, and ends "an unknown `kid` never refetches metadata": a
provider metadata document names its keys by `jwks_uri`, and the key set source of that address refreshes for the
`kid` itself.

[ADR-1652](1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md)
decision 2 lets a document of the kind `jwt-vc-issuer` hold its keys by value in `jwks`, kept with its document. Such a
document is its own key set: a key the issuer adds to its `jwks` is seen only in a fetch of the document, so without a
refetch a credential signed with that key finds no key to verify it until the cached document expires, up to
`MaximumLifetime`, 24 hours, after its fetch (ADR-1616 decision 1).

## Decision

**When a caller asks a provider metadata source for the keys of a `kid` and the cached document holds a `jwks` that
has no key with that `kid`, the source fetches the document again, unless a fetch of it ended less than
`RefreshCooldown` before; then it answers with the cached document's `jwks`.**

1. **Amends ADR-1616 decision 3.** Its last clause, "an unknown `kid` never refetches metadata", holds for a document
   that names its keys by `jwks_uri`, whose key set source refreshes for the `kid` as decision 3 says. A document that
   holds `jwks` is fetched again for an unknown `kid` under decision 3's cooldown. A token without a `kid` starts no
   fetch, and neither does a request for the metadata alone.
2. **The match.** A `kid` is unknown when no key of the cached `jwks` has a key identifier ordinally equal to it.
3. **One fetch and one cooldown per source.** The refetch is the source's one fetch, under ADR-1616 decisions 4 and 5:
   callers that ask for an unknown `kid` at once share it, and no fetch starts within `RefreshCooldown` of the end of
   the last one, whether that one refreshed an expired document, answered an unknown `kid` or failed. A failed refetch
   is answered as ADR-1616 decision 6 answers a failed refresh: the cached document answers until its expiry plus
   `StaleLifetime`.
4. **The answer.** The source answers with the `jwks` of the document it holds once the fetch ends, which may still
   lack the `kid`.

## Options considered

- **(a) ADR-1616 decision 3 for every document.** Rejected: a key an issuer adds to its `jwks` fails every credential
  it signs until the cached document expires, up to 24 hours later.
- **(b) A refetch for every unknown `kid`.** Rejected, as ADR-1616 option (d) is: a forged `kid` in every credential
  would fetch the document for every credential.
- **(c) A refetch of the metadata for an unknown `kid` of a document that names `jwks_uri` too.** Rejected: the key set
  source of that address refreshes for the `kid`, and the document names the same address.
- **(d) A refetch of a document that holds `jwks`, at most once per cooldown, as a `jwks_uri` key set is refreshed.**
  Chosen.

## Consequences

- A key an issuer adds to its JWT VC Issuer Metadata verifies its first credential, or its first after a cooldown, as
  a key added to a `jwks_uri` key set does.
- A forged `kid` costs an issuer's document at most one fetch per cooldown, about two a minute.
- Smell: a fetch of the metadata for an unknown `kid` of a document that names `jwks_uri`, or a refetch for an unknown
  `kid` without the cooldown.

## References

- ADR-1616 (amended) and ADR-1652, linked above
- `src/NCode.Jose.Discovery/Providers/DefaultProviderMetadataSource.cs` and
  `src/NCode.Jose.Discovery/Providers/CachedMetadata.cs`
- [#237](https://github.com/NCodeGroup/Jose/issues/237) (this decision)
