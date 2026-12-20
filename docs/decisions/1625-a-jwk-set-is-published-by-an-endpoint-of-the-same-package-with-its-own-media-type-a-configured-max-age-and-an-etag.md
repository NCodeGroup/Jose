# 1625. A JWK Set is published by an endpoint of the same package with its own media type, a configured max-age and an ETag

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

RFC 7517 §8.5 registers `application/jwk-set+json` for a JWK Set.
[ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md)
decision 8 accepts it, or `application/json`, with no `charset` but `utf-8`;
[ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)
decision 2 revalidates a document that carried an `ETag` with `If-None-Match` and keeps it with the 304's lifetime. RFC
9110 §8.8.3 defines `ETag`; §13.1.2 `If-None-Match`, compared weakly, with `*` matching any current representation;
§15.4.5 a 304, which carries the `Cache-Control` and `ETag` a 200 would. RFC 9111 §5.2.2.1 defines `max-age`.

Measured, as ADR-1616 records on 2026-12-12: Microsoft Entra ID sends its key set with `max-age=86400`, Google with
`max-age=20669` and GitHub Actions with `max-age=3600`, and none of the six answers that ADR-1616 measures carries
an `ETag`.

A `JsonWebKey` holds public members only
([ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md)), and
`JsonWebKeySet.ToJsonString()` writes a set. `IJsonWebKeyProjection.ExportPublicKey` returns a key's public JWK with its
`kid`, `use` and `alg`, or null, as it always does for a symmetric key
(`src/NCode.Jose/JsonWebKeys/SymmetricJsonWebKeyProjection.cs`).
[ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
decision 4 publishes a key in its validity window, an upcoming and a retired key included, never an expired one, which
`KeyMetadata.IsExpired` judges at a given time. `ISecretKeyCollectionProvider.Collection` holds the host's keys, and
`ISecretKeyCollectionProviderFactory.CreateStatic` wraps a fixed set of keys (NCode.Secrets).

The `Map*` overloads that take a `RequestDelegate` return an `IEndpointConventionBuilder`
(`src/Http/Routing/src/Builder/EndpointRouteBuilderExtensions.cs`, `dotnet/aspnetcore` branch `release/10.0`, read
2026-12-12), on which a host chains `RequireCors`, `AllowAnonymous` and `CacheOutput`. RFC 8414 §2 makes `jwks_uri`
whatever URL the metadata names.

## Decision

**`MapJsonWebKeySet` maps a GET and HEAD endpoint of `NCode.Jwt.AspNetCore` that writes the public halves of the host's
unexpired keys as `application/jwk-set+json`, with a `Cache-Control` `max-age` the host sets and a strong `ETag` that a
matching `If-None-Match` turns into a 304; CORS and authorization stay with the host.**

1. **Same package.** The endpoint lives in `NCode.Jwt.AspNetCore`
   ([ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md)),
   beside the schemes.
2. **The mapping.**
   `MapJsonWebKeySet(this IEndpointRouteBuilder endpoints, string pattern,
   Action<JsonWebKeySetEndpointOptions>? configureOptions = null)`
   maps GET and HEAD through `MapMethods` with a `RequestDelegate` and returns its `IEndpointConventionBuilder`. The
   pattern has no default: the host's `jwks_uri` is its own. It resolves `IJsonWebKeyProjectionCatalog`, `TimeProvider`
   and, when no provider is set, `ISecretKeyCollectionProvider` as it maps, so a host without `AddJoseLibrary()` fails
   at start; a mapping registers no service, so it has no `IServiceBuilder` to take as the witness of
   [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)
   decision 4.
3. **Options.** `JsonWebKeySetEndpointOptions` has `KeyCollectionProvider`, an `ISecretKeyCollectionProvider`, or null
   for the registered one, and `CacheMaxAge`, 1 hour by default; a `CacheMaxAge` below zero or above 1 day, the default
   `MaximumLifetime` of a relying party of this product
   ([ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md)
   decisions 1 and 9), throws `ArgumentOutOfRangeException` as the endpoint maps.
4. **The keys.** Each key of the provider's `Collection`, in its order, unless `IsExpired` holds at the
   `TimeProvider`'s time, exported by its projection's `ExportPublicKey`; a key whose type has no projection, or whose
   export is null, is left out. The set is a `JsonWebKeySet` written with `ToJsonString()`, built for each request.
5. **The media type.** `Content-Type: application/jwk-set+json`, with no `charset`.
6. **Cache headers.** `Cache-Control: max-age=` and the whole seconds of `CacheMaxAge`, and a strong `ETag`, the
   base64url of the body's SHA-256 in double quotes, so equal sets give equal tags on every host. A GET or HEAD whose
   `If-None-Match` matches the tag, or is `*`, gets 304 with the same `ETag` and `Cache-Control` and no body; HEAD
   otherwise gets the 200's headers with no body.
7. **CORS and authorization.** The endpoint adds no CORS metadata, `AllowAnonymous` or `RequireAuthorization`; a host
   chains `RequireCors(...)` for browser clients and `AllowAnonymous()` under a fallback authorization policy, and
   caches answers in the server with `CacheOutput()`.

## Options considered

- **(a) A package of its own, such as `NCode.Jwk.AspNetCore`.** Rejected: a second project with the framework
  reference (ADR-1621).
- **(b) `application/json`.** Rejected: RFC 7517 registers the set's own type, and ADR-1615 accepts it.
- **(c) A fixed `max-age`, or none.** Rejected: the host knows how far ahead of its use it publishes a key; an hour,
  GitHub Actions' value, is a default that ADR-1616's refresh for an unknown `kid` backs.
- **(d) A default pattern such as `/.well-known/jwks.json`.** Rejected: no specification names one, and RFC 8414 takes
  whatever `jwks_uri` the metadata names.
- **(e) CORS for every origin.** Rejected: which origins may read it is the host's policy.
- **(f) A set cached in the endpoint.** Rejected: expiry moves with the clock, and output caching is the host's.
- **(g) A GET and HEAD endpoint with the set's media type, a `max-age` and a strong `ETag`.** Chosen.

## Consequences

- A relying party revalidates for a 304; a host publishes a key at least `CacheMaxAge` before it activates, and at
  least the default `MinimumLifetime` of a relying party of this product (ADR-1616 decisions 1 and 9), so a relying
  party that caches the set sees it in time.
- Smell: a private member or an expired key in the set, a `charset` parameter, or a CORS policy the package sets.

## References

- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — registration proves every prerequisite through marker builders
- [ADR-1573](1573-a-json-web-key-holds-only-public-members-and-a-key-that-carries-a-private-member-is-refused.md) — a
  JSON Web Key holds only public members
- [ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md):
  A key signs and encrypts only in its active window, and verifies and decrypts only in its validity window
  — a key's active and validity windows
- [ADR-1615](1615-a-discovery-fetch-is-https-only-follows-no-redirect-reaches-only-vetted-addresses-and-is-bounded-by-polly-core.md):
  A discovery fetch is HTTPS only, follows no redirect, reaches only vetted addresses and is bounded by Polly.Core
  — the discovery fetch and its media types
- [ADR-1616](1616-a-fetched-document-is-cached-within-fixed-bounds-of-its-cache-control-lifetime-and-refreshed-once-per-cooldown-for-an-unknown-kid.md):
  A fetched document is cached within fixed bounds of its Cache-Control lifetime and refreshed once per cooldown for an
  unknown kid
  — the cache of a fetched document, and the providers' measured headers
- [ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md):
  ASP.NET Core support is the opt-in package NCode.Jwt.AspNetCore, the only package that references ASP.NET Core
  — the package
- `src/NCode.Jose/JsonWebKeys/SymmetricJsonWebKeyProjection.cs`
- `src/Http/Routing/src/Builder/EndpointRouteBuilderExtensions.cs` (`dotnet/aspnetcore` branch `release/10.0`, read
  2026-12-12)
- `src/NCode.Secrets.Abstractions/Collections/ISecretKeyCollectionProvider.cs`,
  `src/NCode.Secrets.Abstractions/Collections/ISecretKeyCollectionProviderFactory.cs` and
  `src/NCode.Secrets.Abstractions/Keys/KeyMetadataExtensions.cs` (`NCodeGroup/Secrets` branch `main`, read 2026-12-12)
- `src/NCode.LiveCollections.Abstractions/ICollectionProvider.cs` (`NCodeGroup/LiveCollections` branch `main`, read
  2026-12-12)
- RFC 7517 §8.5 (the `application/jwk-set+json` media type)
- RFC 8414 §2 (`jwks_uri`)
- RFC 9110 §8.8.3, §13.1.2 and §15.4.5 (`ETag`, `If-None-Match` and 304)
- RFC 9111 §5.2.2.1 (`max-age`)
- [#125](https://github.com/NCodeGroup/Jose/issues/125) (this decision)
