# 1661. A DPoP proof's htu carries no userinfo, the DPoP scheme's proof algorithms are registered asymmetric ones, and a 503 carries no challenge

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1580, 1624, 1640

## Context

RFC 9449 §4.2 defines a DPoP proof's `htu` as the HTTP target URI of the request without its query and fragment.
RFC 9110 §7.1 builds a target URI from a scheme, a host, a port and a path, and §4.2.4 says that a sender MUST NOT
generate userinfo, or its `@`, in a target URI or a field value, and that a recipient SHOULD treat userinfo as an error.

[ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md)
decisions 2 and 4 write and compare `htu` without the query and fragment but keep the userinfo, so a request to
`https://user:pass@api.example/orders` signs `user:pass` into its `DPoP` header. Decision 4 accepts a proof's `alg`
only when it names a registered signature algorithm that accepts only asymmetric keys, while
[ADR-1640](1640-the-dpop-scheme-validates-the-token-then-its-proof-and-answers-each-failure-code-as-rfc-9449-names-it.md)
decision 2 lets the host list any name in `ProofAlgorithms`, which every challenge advertises as `algs`.

[ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md)
decision 4 answers an outage with 503 and no `WWW-Authenticate`. ASP.NET Core challenges each scheme an endpoint names
in turn: a `Bearer` challenge before the `DPoP` scheme's 503 leaves its header on the 503, and one after it sets the
status of a response that has started, which throws.

## Decision

**A DPoP proof's `htu` carries no userinfo, the `DPoP` scheme refuses at start a proof algorithm no proof can be
signed with, and the 503 that answers an outage carries no scheme's challenge.**

1. **Creation.** `CreateProofAsync` writes `htu` as the scheme, the host, the port unless it is the default and the
   path of `HttpUri`, without its userinfo, query and fragment.
2. **Validation.** `TryValidateProof` reads `HttpUri` the same way, and refuses a proof whose `htu` carries userinfo,
   an empty one before an `@` included, with "The DPoP proof 'htu' claim must not carry userinfo.".
3. **Proof algorithms.** `IAlgorithmCollection.TryGetAsymmetricSignatureAlgorithm` gets a registered signature
   algorithm whose every key type is asymmetric. The proof service accepts an `alg` through it, and the `DPoP`
   scheme's options validator, after ADR-1640 decision 2's checks, adds a failure naming the scheme and the algorithm
   for each name of `ProofAlgorithms` it doesn't get.
4. **One answer to an outage.** The 503 removes each `WWW-Authenticate` value a scheme wrote before it, and the
   `Bearer` and `DPoP` schemes write no challenge and raise no `OnChallenge` once the status is 503.
5. **Amends.** ADR-1580 decisions 2 and 4, ADR-1624 decision 4 and ADR-1640 decision 2.

## Options considered

- **(a) Refuse a creation URI with userinfo.** Rejected: `HttpClient` sends such a request without the userinfo, and
  the handler of `NCode.Jose.DPoP.Http` would throw for it.
- **(b) Strip userinfo from a proof's `htu` too.** Rejected: a sender never writes it, and accepting it hides a
  client's defect.
- **(c) A list of proof algorithms of the scheme's own.** Rejected: a host registers algorithms, such as `EdDSA`, and
  the two lists would disagree.
- **(d) Strip, refuse, check against the registered set and keep the 503 clean.** Chosen.

## Consequences

- No proof carries a URI's credentials, a host learns at start that it advertises an unusable algorithm, and an
  endpoint that names several schemes answers an outage with one 503.
- Smell: an `htu` with userinfo, a second rule for a proof's algorithms, or a `WWW-Authenticate` on a 503.

## References

- ADR-1580, ADR-1624 and ADR-1640 (amended), linked above
- RFC 9449 (DPoP) §4.2 and §4.3; RFC 9110 §4.2.4 and §7.1
- [#174](https://github.com/NCodeGroup/Jose/issues/174), [#182](https://github.com/NCodeGroup/Jose/issues/182) and
  [#183](https://github.com/NCodeGroup/Jose/issues/183) (this decision)
