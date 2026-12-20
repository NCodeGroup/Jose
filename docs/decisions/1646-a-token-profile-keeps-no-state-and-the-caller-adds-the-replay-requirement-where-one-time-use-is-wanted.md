# 1646. A token profile keeps no state, and the caller adds the replay requirement where one-time use is wanted

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

`ValidateTokenReplay()` adds a `TokenReplayRequirement`, whose handler runs after every other one and adds the hash of
the token's `iss` and `jti` to the registered `IReplayCache` until `exp` plus the clock skew; it needs a
`TokenLifetimeRequirement` that requires `exp`, and fails a token without `jti` with `invalid_claim`
([ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md)).
`AddJoseLibrary` registers an in-memory cache that serves one instance, and a host of several registers a shared store
([ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md));
a cache that cannot answer fails the validation with `replay_cache_unavailable`, which a host answers with 503
([ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md)).
The DPoP request validator makes the replay check itself, since a DPoP proof is made for one request (RFC 9449 §11.1)
([ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md)).

The profiles' specifications, read on 2026-12-13: OpenID Connect Core §9 says a client assertion MUST be used only
once unless the parties negotiate reuse, and RFC 7523 §3 lets a server keep the used `jti` values; Back-Channel Logout
§2.6 makes the check of a logout token's `jti` optional; RFC 8417 §2.2 lets a receiver track the `jti` of the SETs it
received, and it and RFC 9701 §5 advise a SET and an introspection response against carrying an `exp`. OpenID
Connect Core §3.1.3.7 checks an ID token's `nonce` against the value the client sent, and leaves replay detection to
the client.

## Decision

**No profile keeps or reads state: a value that comes from the protocol's state is the caller's argument, and
one-time use is the `TokenReplayRequirement` that the caller adds with `ValidateTokenReplay()`, which no profile
adds.**

1. **No state.** A profile's requirements carry values and its handlers are singletons over the token and the
   requirement alone: they resolve no store, cache or session service and remember nothing between validations.
2. **The caller's values.** The expected `nonce`, the `max_age` sent, the accepted `acr` values, the access token and
   the authorization code the hashes cover, the client identifier and the issuer are arguments or options of the
   profile's method, captured in its requirement records when it is called.
3. **Replay is the caller's.** A caller that wants one-time use calls `ValidateTokenReplay()` after the profile's
   method. A profile whose token carries `exp` and `jti`, such as a JWT access token, a client assertion or a logout
   token, meets that requirement's needs with no further rule.
4. **The guides show it.** The client assertion guide adds `ValidateTokenReplay()`, since OpenID Connect Core §9 says
   an assertion is used once, and says that a host of several instances registers a shared `IReplayCache`; the logout
   token guide shows it as the optional check of §2.6.
5. **Tokens without `exp`.** A SET and an introspection response are advised against carrying an `exp` (RFC 8417
   §2.2, RFC 9701 §5), so the replay requirement, which needs one, fits one only when its issuer sets one; a receiver
   that tracks a SET's `jti` does so in a store of its own after the validation.

## Options considered

- **(a) Each profile adds the replay requirement where its specification asks for one-time use.** Rejected: the
  in-memory default protects one instance only, so a cluster would get a one-time guarantee it does not have unless
  the host registers a shared store, and a cache outage would fail every validation of the profile with 503 without
  the host choosing it.
- **(b) A store per profile, such as a nonce store or a session store to match a logout token's `sid`.** Rejected:
  state belongs to the host, and each store is one more registration and one more way to fail.
- **(c) A request validator per profile that adds the stateful checks, as DPoP has.** Rejected: a DPoP proof is made
  for one request, while a JWT access token is presented on every request until it expires, and these specifications
  leave one-time use optional or to the deployment, except for client assertions, where the caller's replay
  requirement meets it.
- **(d) Stateless profiles, the caller's values as arguments and the caller's replay requirement.** Chosen.

## Consequences

- A validation under a profile depends only on the token, the parameters, the keys and the clock.
- A caller that needs one-time use adds one call; one that forgets it accepts a token again until its `exp`.
- A client that sends a `nonce` keeps it until the ID token arrives and then discards it, so a replayed ID token
  fails the `nonce` check.
- Smell: a profile that resolves `IReplayCache`, a requirement that holds a store, or a handler that remembers a
  `jti`.

## References

- [ADR-1627](1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md):
  The DPoP request validator adds the nonce, binding and replay checks to the proof service's, over state the host can
  replace
  — the DPoP request validator
- [ADR-1628](1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md):
  A replay cache adds a key with an expiry only if it is absent, in one atomic call, and its in-memory default is
  bounded
  — the replay cache
- [ADR-1629](1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md):
  A replay key is a hash of the issuer and jti, or of the key thumbprint and jti, kept until the token or proof is last
  accepted
  — replay keys
- [ADR-1630](1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md):
  A replay cache that cannot answer fails the validation closed with the code replay_cache_unavailable, answered with
  503
  — a replay cache that cannot answer
- [ADR-1643](1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md):
  A token profile is one validation extension method and one encoding builder, and adds a handler only for a rule no
  requirement expresses
  — the profiles' shape
- RFC 7523 §3, RFC 8417 §2.2, RFC 9449 §11.1, RFC 9701 §5 (rfc-editor.org, read 2026-12-13); OpenID Connect Core
  §3.1.3.7 and §9, Back-Channel Logout §2.6 (openid.net, read 2026-12-13)
- `src/NCode.Jwt/Validation/Handlers/TokenReplayRequirementHandler.cs`
- [#140](https://github.com/NCodeGroup/Jose/issues/140) (this decision)
