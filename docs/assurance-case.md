# Assurance Case

This page states NCode.Jose's security requirements, the threats it considers, and why
the design and the way it is built meet them. [architecture.md](architecture.md) describes the components;
[README.md](../README.md) is the user-facing summary.

## Security Requirements

[//]: # "Maintainers: list what the project is expected to do as R1, R2, ..., and what users must not rely on."

NCode.Jose's packages read tokens, messages, keys and documents that come from parties the host doesn't control. They
meet the requirements below, and each names the decision records that decide it. The [Security
considerations](https://jose.ncode.io/guides/security-considerations/) guide says what an application chooses within
them.

- **R1. Accept only authenticated tokens.** The JWT validator accepts only a signed JWT: a compact JWS whose `alg` isn't
  `none`, or a compact JWE whose `cty` is `JWT` that encloses one. No parameter opts into an unsecured JWS, and the
  validator refuses `none` by name even where a host registers such an algorithm. The JOSE library implements neither
  `none` nor `RSA1_5`. A CWT must be signed or MACed: one protected only by encryption is refused, and none of its
  claims is read before its COSE layer verifies.
  ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
  [ADR-1282](decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md),
  [ADR-1410](decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md))
- **R2. Use only the algorithms and keys the caller allows, and only sound ones.** The caller's lists of signature, key
  management, content encryption and compression algorithms are checked against every header before a key is selected or
  a byte is decrypted, and an empty list accepts nothing. An algorithm accepts only its own key types, sizes and curves,
  and a key it doesn't accept is refused before it is used: an RSA key of 2048 to 16 384 bits, an HMAC key at least as
  long as its hash, an ECDSA key on the algorithm's own curve, and an imported elliptic-curve point only once it is
  checked to lie on its curve. A key's `use` and `alg` narrow what it serves, and decryption keys are never inferred
  from verification keys. A JWK thumbprint refuses MD5, and PBES2 refuses an iteration count below 1000 or above twice
  the OWASP count for its hash. Every content encryption key, initialization vector, nonce and salt the packages make
  comes from .NET's cryptographically secure `RandomNumberGenerator`.
  ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
  [ADR-1389](decisions/1389-one-algorithm-name-serves-every-key-type-and-curve-it-declares-and-ecdh-es-agreements-are-registered.md),
  [ADR-1392](decisions/1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md),
  [ADR-1700](decisions/1700-a-jose-message-whose-algorithm-doesnt-accept-the-key-is-refused-with-a-joseinvalidalgorithmexception-before-the-key-is-used.md),
  [ADR-1068](decisions/1068-elliptic-curves-are-one-extensible-catalog-and-an-imported-point-is-checked-against-its-curve.md),
  [ADR-1571](decisions/1571-a-jwk-thumbprint-refuses-the-hash-names-hashalgorithmnameextensions-refuses.md),
  [ADR-1695](decisions/1695-a-pbes2-algorithm-writes-owasps-iteration-count-for-its-hash-by-default-and-refuses-a-count-below-1000-or-above-twice-it.md),
  [ADR-1713](decisions/1713-random-text-comes-from-binarytextencoding-createrandomstring.md))
- **R3. Trust only the issuers, audiences, keys and certificates the caller names.** Provider metadata is used only when
  its `issuer` equals the configured issuer character for character, and a token whose `iss` names no configured issuer
  fails before any request. An `x5c` or `x5chain` builds only to the caller's own trust anchors, never the platform's
  store, and without downloading a certificate, and a JWT whose key comes from an `x5c` chain has its `iss` bound to the
  certificate. The claim checks accept a claim only as a JSON string, or as an array of strings where a collection is
  allowed, and a client assertion counts only when its `aud` is the authorization server's issuer identifier alone.
  ([#230](https://github.com/NCodeGroup/Jose/issues/230),
  [ADR-1618](decisions/1618-provider-metadata-comes-from-the-issuers-well-known-address-and-is-used-only-when-its-issuer-equals-the-one-requested.md),
  [ADR-1668](decisions/1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md),
  [ADR-1652](decisions/1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md),
  [ADR-1654](decisions/1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md),
  [ADR-1664](decisions/1664-a-jwt-whose-key-comes-from-an-x5c-chain-has-its-iss-bound-to-the-certificate-by-a-requirement-of-the-jwt-validator.md),
  [ADR-1641](decisions/1641-the-token-profiles-cover-eight-kinds-of-oauth-and-openid-connect-jwt-and-leave-out-every-endpoint-and-transport.md))
- **R4. Bound how long a token and a key count, and refuse a replay where the caller asks.** A lifetime requirement,
  which every token profile adds, checks `exp`, `nbf` and `iat` within one clock skew and can cap a token's lifetime,
  and a time claim that is present but isn't a valid NumericDate fails the token. A key signs and encrypts only in its
  active window, and verifies and decrypts only until it expires. A replay requirement refuses a second presentation of
  a token, and the DPoP request validator refuses a replayed proof.
  ([ADR-1586](decisions/1586-a-jwt-time-claim-is-checked-within-the-clock-skew-and-a-maximum-lifetime-runs-from-the-earliest-asserted-start.md),
  [NCode.Secrets
  ADR-1579](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md),
  [ADR-1628](decisions/1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md),
  [ADR-1629](decisions/1629-a-replay-key-is-a-hash-of-the-issuer-and-jti-or-of-the-key-thumbprint-and-jti-kept-until-the-token-or-proof-is-last-accepted.md),
  [ADR-1627](decisions/1627-the-dpop-request-validator-adds-the-nonce-binding-and-replay-checks-to-the-proof-services-over-state-the-host-can-replace.md))
- **R5. Fail closed.** A replay cache or DPoP nonce service that can't answer fails the token or proof with its own
  code, and so does a key source whose first fetch hasn't succeeded and a status list whose refresh fails once its
  cached copy is no longer fresh, unless the host sets a `StaleLifetime` for it; the `Bearer` and `DPoP` schemes answer
  each with 503, never with 401. A full in-memory replay cache refuses a new entry rather than evict one that hasn't
  expired. A policy no token can pass, such as a negative clock skew or an empty set of audiences, is refused by its
  builder, by the validator before it reads a token, or by the ASP.NET Core schemes at start. Input that names an
  unregistered algorithm, key type or other member of a vocabulary is refused, not ignored.
  ([ADR-1630](decisions/1630-a-replay-cache-that-cannot-answer-fails-the-validation-closed-with-the-code-replay-cache-unavailable-answered-with-503.md),
  [ADR-1624](decisions/1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md),
  [ADR-1663](decisions/1663-a-status-list-outage-is-answered-with-503-by-the-bearer-and-dpop-schemes.md),
  [ADR-1676](decisions/1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md),
  [ADR-1628](decisions/1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md),
  [ADR-1671](decisions/1671-a-jwt-policy-no-token-can-pass-is-refused-by-its-builders-by-the-validator-before-it-reads-a-token-and-by-the-aspnet-core-schemes-at-start.md),
  [ADR-1659](decisions/1659-a-negative-clock-skew-fails-the-aspnet-core-schemes-at-start-and-a-negative-dpop-proof-lifetime-throws-before-a-proof-is-read.md),
  [ADR-1554](decisions/1554-vocabularies-are-open-unless-provably-closed.md),
  [ADR-1584](decisions/1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md))
- **R6. Reveal nothing an attacker can use.** Every failure of a JWE decryption that depends on the encrypted key, the
  ciphertext or the tag is one `JoseEncryptionException` with no cause, and a content key that fails to unwrap is
  replaced by a random one. No token, claim, key identifier, key material, header value other than `alg` and `enc`,
  address or exception message reaches a metric or a span, a validation failure's message never holds the token, and the
  `Bearer` and `DPoP` schemes answer a refused token with its error code alone. The `Bearer` scheme reads a token only
  from the `Authorization` header, never from a query string or a form body, and a DPoP proof's `htu` never carries a
  URI's userinfo. A JSON Web Key and a key set hold only public members, a fetched key set that carries a private member
  is refused whole, and the JWK Set endpoint never lists a symmetric key.
  ([ADR-1282](decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md),
  [ADR-1638](decisions/1638-no-token-claim-key-identifier-key-material-header-value-or-exception-message-reaches-telemetry-and-a-failure-is-recorded-as-its-code.md),
  [ADR-1564](decisions/1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md),
  [ADR-1622](decisions/1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md),
  [ADR-1624](decisions/1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md),
  [ADR-1640](decisions/1640-the-dpop-scheme-validates-the-token-then-its-proof-and-answers-each-failure-code-as-rfc-9449-names-it.md),
  [ADR-1661](decisions/1661-a-dpop-proofs-htu-carries-no-userinfo-the-dpop-schemes-proof-algorithms-are-registered-asymmetric-ones-and-a-503-carries-no-challenge.md),
  [ADR-1573](decisions/1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md),
  [ADR-1617](decisions/1617-a-fetched-jwk-set-yields-only-public-keys-through-the-projection-catalog-and-a-set-with-a-private-member-is-refused.md),
  [ADR-1625](decisions/1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md))
- **R7. Keep secrets out of reach in memory and in time.** Every key is an NCode.Secrets key, whose private material
  stays encrypted in memory under AES-256-GCM with a key made at random once per process. While the packages use a key,
  its plaintext, and each password, shared secret, decrypted plaintext and payload, is held in a pinned, pooled rental
  zeroed when it is returned, or in a small stack buffer zeroed after use. A JWT's `x5t` and `x5t#S256` header
  parameters are compared with a certificate's hash, an SD-JWT Key Binding JWT's `nonce` and `sd_hash` with their
  expected values and an SD-JWT VC's Type Metadata digest with its document's, each in fixed time, and Ed25519 and Ed448
  sign in constant time with respect to the private key and the nonce. No project of the product allows `unsafe` code.
  ([ADR-1592](decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md),
  [NCode.Secrets
  ADR-1540](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md),
  [ADR-1693](decisions/1693-keys-plaintext-and-payloads-are-held-in-sensitive-rentals-or-zeroed-stack-buffers-nonces-and-salts-are-public-and-a-decryption-can-write-to-the-callers-buffer.md),
  [ADR-1567](decisions/1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md),
  [ADR-1704](decisions/1704-ed25519-multiplies-the-base-point-through-a-precomputed-table-and-verifies-in-variable-time-over-public-values.md),
  [ADR-1705](decisions/1705-ed448-multiplies-the-base-point-through-a-precomputed-table-and-verifies-in-variable-time-over-public-values.md),
  [ADR-1612](decisions/1612-no-project-of-the-product-allows-unsafe-code-and-a-build-guard-refuses-one-that-does.md))
- **R8. Bound the work and memory an input can demand.** A JWE payload is decompressed only when its protected header
  names `zip`, and only up to `MaxDecompressedSizeBytes`, 1 048 576 bytes by default. A JOSE message in the JSON
  serialization carries at most 16 signatures or 16 recipients by default, and one with more is refused before any key
  is used. A COSE message is refused above 1 048 576 bytes, a nesting depth of 32 or 16 signatures or recipients by
  default. A status list decompresses only up to its limit, a discovery fetch reads at most 1 MiB and a status list
  fetch 2 MiB, each by default, the in-memory replay cache holds at most 100 000 entries by default, and the DPoP
  handler reads at most 64 KiB of an error body.
  ([ADR-1611](decisions/1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md),
  [ADR-1694](decisions/1694-a-jose-json-message-carries-at-most-a-configured-number-of-signatures-and-recipients-and-one-with-more-is-refused-before-any-key-is-used.md),
  [ADR-1409](decisions/1409-cose-messages-are-an-opt-in-package-family-over-system-formats-cbor-and-the-familys-keys-and-algorithms.md),
  [ADR-1650](decisions/1650-a-status-list-has-1-2-4-or-8-bits-per-token-decompresses-only-up-to-a-stated-limit-requires-exp-and-reads-ttl-as-a-cache-hint.md),
  [ADR-1615](decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md),
  [ADR-1676](decisions/1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md),
  [ADR-1628](decisions/1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md),
  [ADR-1633](decisions/1633-dpop-proofs-are-added-to-httpclient-requests-by-a-handler-of-the-opt-in-package-ncode-jose-dpop-http-which-retries-once-for-a-nonce.md))
- **R9. Reach only the addresses that are safe to reach.** A discovery fetch is a GET of an absolute `https` address
  that follows no redirect, uses no proxy and connects only to an address its connect callback vetted: never a
  link-local or other special-purpose address, and a loopback or private one only for a source the host's configuration
  allows it. Such a source may also opt into `http` on a loopback host, and its `http` fetch connects only to a
  loopback address. The status list resolver follows at most 3 redirects by default, each to an `https` address it
  vets again. A certificate chain builds without downloading a certificate, and its revocation is checked online only
  when the caller asks, once the chain has built to the caller's anchors.
  ([ADR-1615](decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md),
  [ADR-1728](decisions/1728-a-configured-discovery-source-may-fetch-over-http-from-a-loopback-host-when-its-options-opt-in.md),
  [ADR-1676](decisions/1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md),
  [ADR-1654](decisions/1654-a-cose-signers-x5chain-supplies-its-key-only-once-the-callers-x509chainpolicy-builds-it-to-the-callers-own-trust-anchors.md),
  [ADR-1652](decisions/1652-an-sd-jwt-vc-issuers-key-comes-from-an-x5c-chain-to-a-stated-trust-anchor-or-from-its-jwt-vc-issuer-metadata-through-ncode-jose-discovery.md))
- **R10. Read untrusted input strictly.** Every NumericDate and whole number a remote party sends is read through one
  strict, range-guarded reader, and text goes only through strict encodings. A JWS or JWE in the JSON serialization
  whose protected and unprotected headers name the same parameter is refused
  ([#296](https://github.com/NCodeGroup/Jose/issues/296)), `zip` counts only in the protected header, the enclosed JWS's
  header of a Nested JWT is checked against the caller's lists once its JWE is decrypted and before its key is resolved,
  and a CWT's registered claims are typed strictly. The parsers of untrusted input are fuzzed every day.
  ([ADR-1563](decisions/1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md),
  [ADR-1567](decisions/1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md),
  [ADR-1611](decisions/1611-a-jwe-payload-decompresses-only-up-to-a-configured-limit-and-a-failed-decompression-is-an-error-of-its-own.md),
  [ADR-1697](decisions/1697-a-nested-jwts-enclosed-header-is-checked-after-its-jwe-is-decrypted-and-a-discovery-fetch-is-tagged-with-its-document.md),
  [ADR-1410](decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md),
  [ADR-1692](decisions/1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md))
- **R11. Apply only what was checked.** The parameters and options copy each collection when it is set, and the JWT
  validator copies its requirements when a validation starts, so a collection the caller changes during a call changes
  nothing that is checked, applied or written.
  ([ADR-1686](decisions/1686-the-jose-jwt-and-sd-jwt-parameters-and-options-own-their-collections-and-keep-a-json-dictionarys-order.md),
  [ADR-1683](decisions/1683-the-cose-and-cwt-parameters-and-options-own-their-collections-and-an-anchored-chain-builds-from-the-policy-it-checks.md),
  [ADR-1688](decisions/1688-a-jwt-validation-applies-the-requirements-and-clock-skew-it-checked-and-the-jose-serializer-refuses-a-callers-zip.md))
- **R12. Depend on no package with a known vulnerability.** Each dependency is pinned at one version for every project
  and moved by reviewed updates, the CI build fails on a NuGet vulnerability warning, and a release that moves a
  dependency off a vulnerability names its advisory under Security in [CHANGELOG.md](../CHANGELOG.md), as 1.0.0 named
  GHSA-jhxf-6qff-p2jg (CVE-2026-128145) in `System.Formats.Cbor`.
  ([ADR-0008](decisions/project-template/0008-external-inputs-are-pinned-and-kept-current.md),
  [ADR-0101](decisions/project-template/0101-central-package-management.md))

Users must not rely on the packages for these:

- **A safe policy by default.** A `null` algorithm list accepts every algorithm the host registers, a JWT validation
  without `ValidateTokenLifetime()` or a token profile accepts a token that expired long ago, and with neither
  `ValidationKeys` nor a key resolver the validator trusts every key in the host's own key collection. A host at a trust
  boundary states its policy.
  ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
  [ADR-1586](decisions/1586-a-jwt-time-claim-is-checked-within-the-clock-skew-and-a-maximum-lifetime-runs-from-the-earliest-asserted-start.md))
- **One-time use.** A token can be presented again until it expires unless the caller adds the replay requirement, which
  no token profile adds, and the default replay cache serves one process.
  ([ADR-1646](decisions/1646-a-token-profile-keeps-no-state-and-the-caller-adds-the-replay-requirement-where-one-time-use-is-wanted.md),
  [ADR-1628](decisions/1628-a-replay-cache-adds-a-key-with-an-expiry-only-if-it-is-absent-in-one-atomic-call-and-its-in-memory-default-is-bounded.md))
- **Protection from code in the process.** Code that runs in the host's process can use its keys, a native key handle
  copies key material while an operation runs, and an encrypted CWT's claims set and its inner message are built in
  plain arrays that nothing zeroes. The protection in memory is defense in depth against what reads the process from
  outside, such as a memory dump. ([NCode.Secrets
  ADR-1540](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md),
  [ADR-1693](decisions/1693-keys-plaintext-and-payloads-are-held-in-sensitive-rentals-or-zeroed-stack-buffers-nonces-and-salts-are-public-and-a-decryption-can-write-to-the-callers-buffer.md))
- **Forward secrecy or post-quantum encryption.** JWE's ECDH-ES and COSE's ECDH are one-pass agreements to a static
  recipient key, and no key management algorithm the packages register is post-quantum: ML-DSA makes only signatures
  post-quantum.
  ([ADR-1118](decisions/1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md))
- **Immediate removal of a remote key.** A key removed from a remote key set stays trusted until each host's cached copy
  expires, up to `MaximumLifetime`, 24 hours by default, and for up to `StaleLifetime`, 1 hour by default, more while
  refreshes fail.
  ([ADR-1616](decisions/1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md))
- **Key identifiers kept out of logs.** Telemetry never holds a `kid`, but the exception of a failed validation names
  each key it tried by its `kid`, and the `Bearer` and `DPoP` schemes log that exception.
  ([ADR-1564](decisions/1564-a-jwt-validation-failure-carries-a-machine-readable-code-set-where-the-failure-is-detected.md),
  [ADR-1624](decisions/1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md))
- **A bounded request.** The limits bound what a token makes the packages produce, not the size of the request body or
  header that carries it.
- **An algorithm a host registers itself.** The vocabulary of algorithms stays open, so a host that registers its own
  algorithm, such as an `RSA1_5`, takes on its risk; the JWT validator still refuses `none` by name.
  ([ADR-1282](decisions/1282-the-jose-library-implements-neither-none-nor-rsa1-5-and-a-failed-jwe-decryption-reveals-no-cause.md),
  [ADR-1554](decisions/1554-vocabularies-are-open-unless-provably-closed.md))

## Threat Model

[//]: # "Maintainers: add a table (Threat, In scope, Countered by) and state the trust boundary."

The trust boundary is the edge of the host's process. Inside it, and trusted, are the host's code and configuration; the
parameters, options, keys, key providers and trust anchors it gives the packages; NCode.Secrets; the .NET runtime; and
the platform's own cryptography libraries, such as OpenSSL on Linux. Outside it, and untrusted, is everything the
packages read from elsewhere: each token, proof and message (a JWS, a JWE, a JWT, an SD-JWT and its disclosures, a DPoP
proof, a COSE message or a CWT), each JSON Web Key and key set, each certificate a message carries, each document a
fetch returns (a key set, provider metadata, JWT VC Issuer Metadata or a status list token), each server a fetch
reaches, and each HTTP header the ASP.NET Core schemes read. An attacker can craft, alter, replay and resend any of
these, run a server that a token or a document names, and observe the answers, their timing and the host's telemetry.

| Threat | In scope | Countered by |
| --- | --- | --- |
| A forged or unsigned token, such as one whose `alg` is `none` | Yes | R1, R2 |
| Algorithm confusion: a token that makes a key serve another algorithm, such as an RSA public key used as an HMAC secret | Yes | R2 |
| A weak algorithm or key: `RSA1_5` padding, a short RSA or HMAC key, a point off its curve, a low PBES2 iteration count or an MD5 thumbprint | Yes | R2 |
| A token from an issuer, for an audience or under a certificate the caller doesn't trust | Yes | R3 |
| An expired token, a token signed by an expired key, or a replayed token or DPoP proof | Yes; a replayed token where the caller adds the replay requirement | R4 |
| A decryption oracle: a JWE whose failures differ by their cause | Yes | R6 |
| Disclosure of a token, a claim or a key through an error, a response, a log, telemetry or a published key set | Yes | R6 |
| A timing side channel in a comparison, or in Ed25519 or Ed448 signing | Yes | R7 |
| Key material read from a memory dump, a crash report or a swap file | Yes, as defense in depth | R7 |
| Exhaustion of memory or time: a compression bomb, a message with many signatures or recipients, an oversized message or response, or a costly PBES2 iteration count | Yes | R2, R8 |
| Server-side request forgery through a `jwks_uri`, an issuer, a status list's URI or a certificate's addresses | Yes | R9 |
| Malformed or ambiguous input: a number sent as a string, an unprotected header parameter beside a protected one, `zip` in an unprotected header, or input that crashes a parser | Yes | R10 |
| An outage of a replay cache, nonce service, key source or status list taken as an accepted token | Yes | R5 |
| A policy that no token can pass, such as a negative clock skew or an empty set of audiences | Yes | R5 |
| A collection the caller changes while a call runs | Yes | R11 |
| A dependency with a known vulnerability, such as denial of service on crafted CBOR | Yes; a dependency's own flaw is reported to its project, as [SECURITY.md](../SECURITY.md#scope) says | R12 |
| A tampered package or build | Yes | Release integrity, Review and Dependencies under Evidence |
| A quantum attacker | Signatures only | ML-DSA signatures ([ADR-1118](decisions/1118-ml-dsa-post-quantum-signatures-ship-in-the-core-libraries-over-the-bcl-mldsa-type.md)) |
| Code that runs in the host's process, or a compromised host or operating system | No | None |
| A flaw in the platform's cryptography libraries | No | None |

## Secure Design Principles Applied

[//]: # "Maintainers: say how the design applies economy of mechanism, fail-safe defaults, complete mediation, least
privilege and open design."

The design applies Saltzer and Schroeder's principles, each where it says:

- **Economy of mechanism.** Each check is one mechanism that every caller reaches. An algorithm's `IsKeyCompatible`
  decides whether it accepts a key, for the serializer, the credential selector and the DPoP proof service alike
  ([ADR-1392](decisions/1392-ecdsa-and-eddsa-algorithms-are-fully-specified-and-bound-to-their-curve-and-es256k-is-opt-in.md),
  [ADR-1700](decisions/1700-a-jose-message-whose-algorithm-doesnt-accept-the-key-is-refused-with-a-joseinvalidalgorithmexception-before-the-key-is-used.md),
  [ADR-1720](decisions/1720-an-algorithm-checks-its-key-through-the-algorithm-contract-and-the-packages-hold-no-copy-of-a-key-model-helper.md)).
  `X509AnchoredChain` is the one build of every `x5c` and `x5chain` to the caller's anchors
  ([ADR-1668](decisions/1668-one-type-of-ncode-jose-abstractions-builds-every-x5c-and-x5chain-to-the-callers-own-trust-anchors-and-states-the-rule-their-policy-obeys.md)),
  one strict reader reads every NumericDate a remote party sends
  ([ADR-1563](decisions/1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md)),
  one catalog screens a JSON Web Key for private members
  ([ADR-1584](decisions/1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md)),
  and one cached document source fetches and caches every discovery document
  ([ADR-1679](decisions/1679-one-cached-document-source-type-caches-every-discovery-document-and-each-kind-supplies-only-its-fetch-read-and-lifetime.md)).
  The packages build on .NET's `System.Security.Cryptography` and implement a primitive themselves only where .NET has
  none, as the opt-in `NCode.Jose.EdDsa` does for Ed25519, Ed448, X25519 and X448
  ([ADR-1390](decisions/1390-the-opt-in-eddsa-package-implements-ed25519-ed448-x25519-and-x448-clean-room-over-okp-keys.md)).
- **Fail-safe defaults.** Access is refused unless it is granted. The JWT validator accepts only a signed token and has
  no parameter that accepts an unsigned one, an empty algorithm list accepts nothing, and a CWT validation requires its
  algorithms and issuers
  ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
  [ADR-1410](decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md)).
  Input that names an unregistered algorithm, key type or other member of a vocabulary is refused
  ([ADR-1554](decisions/1554-vocabularies-are-open-unless-provably-closed.md)), a JSON Web Key whose `kty` no key type
  registers is screened against every private member name the catalog knows
  ([ADR-1584](decisions/1584-the-key-type-catalog-screens-a-json-web-key-element-for-private-material-and-one-without-a-registered-kty-fails-closed.md)),
  a fetch reaches no loopback or private address unless its source allows it
  ([ADR-1615](decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)),
  and an outage fails a token closed (R5). The one permissive default, a `null` algorithm list that accepts every
  registered algorithm, stands where the library can't know the caller's policy, and every token profile and both
  ASP.NET Core schemes require the caller to name its signature algorithms
  ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
  [ADR-1622](decisions/1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md),
  [ADR-1671](decisions/1671-a-jwt-policy-no-token-can-pass-is-refused-by-its-builders-by-the-validator-before-it-reads-a-token-and-by-the-aspnet-core-schemes-at-start.md)).
- **Complete mediation.** Every header of a JWT is checked against the caller's lists before the first cryptographic
  operation that uses its algorithm, the enclosed JWS's header of a Nested JWT included
  ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md),
  [ADR-1697](decisions/1697-a-nested-jwts-enclosed-header-is-checked-after-its-jwe-is-decrypted-and-a-discovery-fetch-is-tagged-with-its-document.md)).
  The serializer asks the algorithm whether it accepts the key before it uses the key with the algorithm a message's
  header names
  ([ADR-1700](decisions/1700-a-jose-message-whose-algorithm-doesnt-accept-the-key-is-refused-with-a-joseinvalidalgorithmexception-before-the-key-is-used.md)),
  a CWT's claims are read only after its COSE layer verifies
  ([ADR-1410](decisions/1410-a-cwt-is-validated-fail-closed-and-its-claims-are-read-only-after-its-cose-layer-verifies.md)),
  the connect callback vets every address a fetch connects to, and the status list resolver vets each redirect again
  ([ADR-1615](decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md),
  [ADR-1676](decisions/1676-ncode-jose-discovery-ships-an-http-status-list-token-resolver-that-follows-a-bounded-number-of-redirects-and-caches-each-token-within-its-ttl-and-exp.md)).
  A JWT validation checks and applies only the requirements it copied when it started
  ([ADR-1688](decisions/1688-a-jwt-validation-applies-the-requirements-and-clock-skew-it-checked-and-the-jose-serializer-refuses-a-callers-zip.md)).
- **Least privilege.** A key serves only the role it is given: validation keys verify and decryption keys decrypt, a
  key's `use` and `alg` narrow it further
  ([ADR-1154](decisions/1154-jwts-are-validated-only-as-signed-tokens-by-requirements-and-handlers-under-the-callers-stated-policy.md)),
  a key signs and encrypts only in its active window ([NCode.Secrets
  ADR-1579](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)),
  and the credential selector signs only with a key that holds its private half, so another issuer's public key never
  signs
  ([ADR-1722](decisions/1722-the-credential-selector-takes-the-current-key-the-algorithm-accepts-and-signs-only-with-a-key-that-holds-its-private-half.md)).
  A remote key in AWS KMS, Azure Key Vault or Google Cloud KMS never leaves its service, and each signature it returns
  is checked against its public half ([NCode.Secrets
  ADR-1575](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)).
  No project allows `unsafe` code
  ([ADR-1612](decisions/1612-no-project-of-the-product-allows-unsafe-code-and-a-build-guard-refuses-one-that-does.md)),
  and only `NCode.Jwt.AspNetCore` references ASP.NET Core
  ([ADR-1621](decisions/1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md)).
- **Open design.** Security rests on the keys alone, never on the secrecy of the design. The packages implement
  published specifications, such as RFC 7515 to RFC 7519, RFC 9052 and FIPS 204; the source and every decision record
  are public under the Apache-2.0 license; and the algorithms page is written by tests from the algorithms the packages
  register
  ([ADR-1691](decisions/1691-the-algorithms-pages-tables-are-written-by-tests-from-the-algorithms-the-packages-register.md)).
  In memory, the one secret besides the keys is the per-process key that encrypts them, which is made at random and
  never stored or exported ([NCode.Secrets
  ADR-1540](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
- **Least common mechanism.** State is kept apart where sharing it would let one party reach another: a source that may
  reach the private network fetches through a named client of its own, so it never shares a pooled connection with the
  others
  ([ADR-1615](decisions/1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)),
  and a replay cache and a DPoP nonce service keep a separate state for each partition a host names, such as one for
  each tenant
  ([ADR-1716](decisions/1716-a-replay-cache-and-a-dpop-nonce-service-keep-a-separate-state-for-each-partition-a-caller-names.md)).
- **Psychological acceptability.** The safe path is the short one. A token profile, such as `ValidateAccessToken` or
  `ValidateIdToken`, adds its specification's checks in one call
  ([ADR-1643](decisions/1643-a-token-profile-is-one-validation-extension-method-and-one-encoding-builder-and-adds-a-handler-only-for-a-rule-no-requirement-expresses.md)),
  the ASP.NET Core schemes refuse to start with a policy that no token can pass or that names no signature algorithm
  ([ADR-1671](decisions/1671-a-jwt-policy-no-token-can-pass-is-refused-by-its-builders-by-the-validator-before-it-reads-a-token-and-by-the-aspnet-core-schemes-at-start.md)),
  and the [Security considerations](https://jose.ncode.io/guides/security-considerations/) guide names each choice left
  to the application and its default.
- **Defense in depth.** Keys stay encrypted in memory even inside the trusted process, plaintext is zeroed when the
  operation that needed it ends
  ([ADR-1693](decisions/1693-keys-plaintext-and-payloads-are-held-in-sensitive-rentals-or-zeroed-stack-buffers-nonces-and-salts-are-public-and-a-decryption-can-write-to-the-callers-buffer.md)),
  the parsers of untrusted input are fuzzed every day
  ([ADR-1692](decisions/1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)),
  and the build bans the lenient encodings, the bare buffer sources and, in the packages, the throwing Unix-time
  factories
  ([ADR-1549](decisions/1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)).

## Common Weaknesses Countered

[//]: # "Maintainers: list the CWE ids the design counters, each with the requirement that counters it."

The design counters these weaknesses of the [CWE](https://cwe.mitre.org/) list, each through the requirements named:

- **CWE-20**, Improper Input Validation: R2 and R10.
- **CWE-119**, Improper Restriction of Operations within the Bounds of a Memory Buffer: R7, since no project allows
  `unsafe` code.
- **CWE-200**, Exposure of Sensitive Information to an Unauthorized Actor: R6.
- **CWE-203**, Observable Discrepancy: R6.
- **CWE-208**, Observable Timing Discrepancy: R7.
- **CWE-209**, Generation of Error Message Containing Sensitive Information: R6.
- **CWE-226**, Sensitive Information in Resource Not Removed Before Reuse: R7.
- **CWE-287**, Improper Authentication: R1 and R3.
- **CWE-294**, Authentication Bypass by Capture-replay: R4.
- **CWE-295**, Improper Certificate Validation: R3 and R9.
- **CWE-316**, Cleartext Storage of Sensitive Information in Memory: R7.
- **CWE-324**, Use of a Key Past its Expiration Date: R4.
- **CWE-326**, Inadequate Encryption Strength: R2.
- **CWE-327**, Use of a Broken or Risky Cryptographic Algorithm: R1 and R2.
- **CWE-338**, Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG): R2.
- **CWE-345**, Insufficient Verification of Data Authenticity: R1 and R10.
- **CWE-347**, Improper Verification of Cryptographic Signature: R1.
- **CWE-367**, Time-of-check Time-of-use (TOCTOU) Race Condition: R11.
- **CWE-409**, Improper Handling of Highly Compressed Data (Data Amplification): R8.
- **CWE-522**, Insufficiently Protected Credentials: R6.
- **CWE-532**, Insertion of Sensitive Information into Log File: R6.
- **CWE-598**, Use of GET Request Method With Sensitive Query Strings: R6.
- **CWE-613**, Insufficient Session Expiration: R4.
- **CWE-636**, Not Failing Securely ('Failing Open'): R5.
- **CWE-757**, Selection of Less-Secure Algorithm During Negotiation ('Algorithm Downgrade'): R2.
- **CWE-770**, Allocation of Resources Without Limits or Throttling: R8.
- **CWE-916**, Use of Password Hash With Insufficient Computational Effort: R2.
- **CWE-918**, Server-Side Request Forgery (SSRF): R9.
- **CWE-1395**, Dependency on Vulnerable Third-Party Component: R12.

## Evidence

[//]: # "Maintainers: add the tests and the coverage the project keeps."

- **Gate:** `./build/gate.ps1` checks the build guards of `Directory.Build.targets` and
  `build/NCode.Jose.Boundary.targets` against fixture projects (`./build/Test-BuildGuards.ps1`,
  [ADR-1559](decisions/1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)),
  then runs the Definition of Done, `./build/dod.ps1`, which builds in Release with warnings as errors
  ([ADR-0100](decisions/project-template/0100-warnings-are-errors-in-every-project.md)), runs the analyzers, the
  repository's own in `analyzers/NCode.Jose.Analyzers` included, and the banned-API lists, `build/BannedSymbols.txt`
  and the `BannedSymbols.*.txt` files at the repository root
  ([ADR-0102](decisions/project-template/0102-disallowed-apis-are-banned-at-build-time.md),
  [ADR-1549](decisions/1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)),
  and runs the tests; CI runs `./build/gate.ps1` on every pull request.
- **Static analysis:** with `.github/workflows/codeql.yml`, which runs CodeQL on every pull request, a fork's too, or
  else CodeQL's default setup configured and analyzing at least one language, the repository ruleset blocks a pull
  request that adds a CodeQL alert at warning level or above, or a security alert of any severity
  ([ADR-0005](decisions/project-template/0005-the-default-branch-accepts-changes-only-through-pull-requests.md),
  [ADR-0030](decisions/project-template/0030-the-code-scanning-rule-is-added-only-where-codeql-analyzes-a-language.md),
  [ADR-0044](decisions/project-template/0044-a-fork-pull-request-merges-without-a-bypass.md)).
- **Review:** every change reaches the default branch through a pull request with passing CI and every conversation
  resolved, and the ruleset refuses force pushes and deletion
  ([ADR-0005](decisions/project-template/0005-the-default-branch-accepts-changes-only-through-pull-requests.md),
  [ADR-0014](decisions/project-template/0014-every-pull-request-discussion-is-remediated-and-replied-to-before-it-merges.md)).
  NCode Review reviews each pull request and approves a clean one.
- **Dependencies:** pinned, and moved by reviewed updates
  ([ADR-0008](decisions/project-template/0008-external-inputs-are-pinned-and-kept-current.md)) that wait three days for
  a new version ([ADR-0009](decisions/project-template/0009-new-dependency-versions-wait-a-cooldown.md)). Dependabot
  proposes the updates. Central package management keeps one version of each package
  ([ADR-0101](decisions/project-template/0101-central-package-management.md)).
- **Release integrity:** packages are deterministic and source-linked
  ([ADR-0130](decisions/project-template/0130-source-link-and-symbol-packages.md)).
  `publish.yml` builds them from a tagged commit the default branch or a protected release line holds and pushes them
  through nuget.org trusted publishing with no stored key, from the `nuget` environment, which takes release tags only
  ([ADR-0074](decisions/project-template/0074-images-publish-from-protected-release-lines-and-only-where-releases-publish-and-their-check-caches-layers.md),
  [ADR-0135](decisions/project-template/0135-packages-are-published-from-a-github-release-through-trusted-publishing.md),
  [ADR-0137](decisions/project-template/0137-the-release-workflow-starts-package-publishing.md)), and each release
  carries signed provenance and an SBOM ([ADR-0139](decisions/project-template/0139-releases-carry-build-provenance.md),
  [ADR-0151](decisions/project-template/0151-release-follow-ups-are-jobs-publish-calls.md)).
  [SECURITY.md](../SECURITY.md#verify-a-package) says how to verify a package.
- **Response:** [SECURITY.md](../SECURITY.md) defines private reporting, coordinated disclosure and credit.

## Security Reviews

[//]: # "Maintainers: record each security review, newest first: its date, who did it, what it covered (the security
requirements and the trust boundary above) and what it found. The OpenSSF Best Practices gold level asks for one in
the last five years."

None recorded yet.
