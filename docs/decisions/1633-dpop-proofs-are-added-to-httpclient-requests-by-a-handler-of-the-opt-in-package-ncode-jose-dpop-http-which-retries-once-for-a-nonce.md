# 1633. DPoP proofs are added to HttpClient requests by a handler of the opt-in package NCode.Jose.DPoP.Http, which retries once for a nonce

- **Status:** Accepted (amended by 1717)
- **Date:** 2026-12-12
- **Deciders:** NCode Group
- **Amends:** 1614

## Context

RFC 9449 §7.3: a client should make a unique proof even when it retries. §8: a client that receives `use_dpop_nonce`
typically retries with the nonce supplied, which is opaque to it, and a response carries at most one `DPoP-Nonce`
header. §8.2: a client uses a nonce a 200 response supplies for its later requests. §9: a nonce is used only at the
server that issued it, and a resource server asks for one with 401 and `WWW-Authenticate: DPoP error="use_dpop_nonce"`.
RFC 6749 §5.2: an error response is a JSON object with an `error` member. RFC 6454 §4: an origin is a URI's scheme, host
and port.

`IHttpClientBuilder` and `AddHttpMessageHandler` are in `Microsoft.Extensions.Http`, which
`build/NCode.Jose.Boundary.targets` allows for `NCode.Jose.Discovery` alone
(`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12;
[ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md)
decision 6); `DelegatingHandler` is in `System.Net.Http`.

`HttpClient` refuses to send one request message twice (`MarkAsSent`, `dotnet/runtime` branch `release/10.0`,
`src/libraries/System.Net.Http/src/System/Net/Http/HttpClient.cs`, read 2026-12-12), a check of `HttpClient`, not of a
handler. `StreamContent` over a stream that cannot seek throws `InvalidOperationException` when sent a second time (same
branch, `StreamContent.cs`). `IHttpClientFactory` rotates a client's handlers every `HandlerLifetime`, 2 minutes by
default (same branch, `src/libraries/Microsoft.Extensions.Http/src/HttpClientFactoryOptions.cs`).

Duende's `ProofTokenMessageHandler` keeps one nonce per handler and, on an unsuccessful response whose `DPoP-Nonce`
differs from it, sends the request again once (`DuendeSoftware/foss` branch `main`,
`identity-model-oidc-client/src/IdentityModel.OidcClient.Extensions/DPoP/ProofTokenMessageHandler.cs`, read 2026-12-12).

## Decision

**A delegating handler of the opt-in package `NCode.Jose.DPoP.Http`, added with `AddDPoPProofs` on an
`IHttpClientBuilder`, puts a fresh proof in each request's `DPoP` header, keeps the last `DPoP-Nonce` per client and
origin, and retries a request once when the server answers `use_dpop_nonce`, only when its body can be sent again.**

1. **A package of its own.** `NCode.Jose.DPoP.Http`, root namespace `NCode.Jose.DPoP.Http`
   ([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
   decisions 3 and 5), with no `.Abstractions` pair
   ([ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md)
   decision 4). It references `NCode.Jose.Abstractions`, `NCode.Secrets.Abstractions`, `NCode.Registration`,
   `Microsoft.Extensions.DependencyInjection.Abstractions` and `Microsoft.Extensions.Http`, and no implementation
   package (ADR-1557 decision 2); the host registers `IDPoPProofService` with `AddJoseLibrary`.
2. **The boundary.** `build/NCode.Jose.Boundary.targets` allows `Microsoft.Extensions.Http` for `NCode.Jose.DPoP.Http`
   too, through `Project` metadata
   ([ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
   decision 6), in #132, which adds the project; `NCode.Jwk`, `NCode.Jwt` and every `.Abstractions` package reference no
   HTTP package (ADR-1614 decision 7).
3. **Registration.** `AddDPoPProofs` extends `IHttpClientBuilder`, takes the JOSE library's
   `IServiceBuilder<JoseLibrary>` as a required parameter, used only as a compile-time witness that `AddJoseLibrary`
   ran, as
   [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md)
   decision 4 asks of a registration whose receiver carries no marker, and returns its receiver. It adds the handler
   with `AddHttpMessageHandler`, registers the nonce store of decision 5 with `TryAddSingleton`, and calls
   `signingCredentials` once for each handler the factory builds; the credentials' key is asymmetric (ADR-1580
   decision 2):

   ```csharp
   IHttpClientBuilder AddDPoPProofs(
       this IHttpClientBuilder builder,
       IServiceBuilder<JoseLibrary> jose,
       Func<IServiceProvider, JoseSigningCredentials> signingCredentials
   )
   ```

4. **The proof.** For each attempt the handler calls `IDPoPProofService.CreateProofAsync` with the request's method and
   URI, the nonce held for its origin, and the access token when the `Authorization` header's scheme is `DPoP` (RFC 9449
   §7.1), in any case (RFC 9110 §11.1), and sets the `DPoP` header, replacing any; each attempt has a fresh `jti`
   (RFC 9449 §7.3). It never sets `Authorization`.
5. **The nonce.** A singleton the package registers keeps the last `DPoP-Nonce` per client name and origin, so the
   factory's handler rotation keeps it and one server's nonce never reaches another (§9). It takes the nonce from any
   response with exactly one `DPoP-Nonce` header whose value is `1*NQCHAR` (§8.1, §8.2), and ignores the header of a
   response that has more than one. It holds at most 1,000 entries and is emptied when an add finds it full, which costs
   each origin one retry.
6. **When to retry.** On a 401 whose `WWW-Authenticate` holds a `DPoP` challenge with `error="use_dpop_nonce"` (§9), or
   a 400 whose `application/json` body, read up to 64 KiB, is an object whose `error` is `use_dpop_nonce` (§8, RFC 6749
   §5.2), when the response has one valid `DPoP-Nonce` that differs from the nonce the request carried.
7. **Once, and only with a body that can be sent again.** A request with no content, or with a `ByteArrayContent`, which
   `StringContent` and `FormUrlEncodedContent` derive from, or a `ReadOnlyMemoryContent`, is retried: the handler
   disposes the first response, sends the same request message through its inner handler with a fresh proof, and
   returns the retry's response whatever it says. Any other content, such as a `StreamContent` or a `MultipartContent`,
   is not retried: the response is returned as it is, and its nonce serves the next request.
8. **Nothing leaves the request.** The handler sends a proof only in the request's `DPoP` header and logs neither a
   proof nor an access token
   ([project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)).
9. **Amends.** This record amends ADR-1614 decision 6: `Microsoft.Extensions.Http` is allowed for
   `NCode.Jose.Discovery` and `NCode.Jose.DPoP.Http`. ADR-1614's other decisions hold, decision 7's list of packages
   that reference no HTTP package among them.

## Options considered

- **(a) In `NCode.Jose`.** Rejected: every JOSE consumer would take `Microsoft.Extensions.Http`.
- **(b) In `NCode.Jose.Discovery`.** Rejected: sending proofs is not fetching keys, and a client would take `Polly.Core`
  with it.
- **(c) One nonce per handler, and a retry on any unsuccessful response with another nonce, as Duende's handler does.**
  Rejected: the factory rotates handlers every 2 minutes, one nonce for every origin sends a server's nonce to another,
  and a request refused for another cause is sent twice.
- **(d) Every body buffered so that any request can be retried.** Rejected: a streamed upload would be held in memory.
- **(e) More than one retry.** Rejected: a server that refuses every nonce makes a loop.
- **(f) A handler of its own package that retries once a body it can send again.** Chosen.

## Consequences

- A client writes no nonce loop.
- Smell: a second retry, a `StreamContent` sent twice, a nonce sent to another origin, or a proof in a log.

## References

- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product and its package names
- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the allowed package check
- [ADR-1553](1553-registration-proves-every-prerequisite-at-compile-time-through-ncode-registrations-marker-builders.md):
  Registration proves every prerequisite at compile time through NCode.Registration's marker builders
  — registration through marker builders
- [ADR-1557](1557-each-capability-is-an-abstractions-and-implementation-pair-and-an-implementation-depends-only-on-abstractions.md):
  Each capability is an .Abstractions and implementation pair, and an implementation depends only on abstractions
  — abstractions and implementation pairs
- [ADR-1580](1580-dpop-proofs-are-created-and-validated-by-one-jose-service-and-their-stateful-checks-stay-with-the-caller.md):
  DPoP proofs are created and validated by one JOSE service, and their stateful checks stay with the caller
  — DPoP proofs
- [ADR-1614](1614-remote-key-sets-and-provider-metadata-are-the-package-pair-ncode-jose-discovery-which-fetches-through-ihttpclientfactory.md):
  Remote key sets and provider metadata are the package pair NCode.Jose.Discovery, which fetches through
  IHttpClientFactory
  — remote key sets and provider metadata, amended by this record
- [project-template ADR-0146](project-template/0146-secrets-are-never-logged-compared-in-constant-time-and-shown-once.md)
  — secrets
- RFC 6454 (The Web Origin Concept) §4
- RFC 6749 (OAuth 2.0) §5.2
- RFC 9110 (HTTP Semantics) §11.1
- RFC 9449 (DPoP) §7.1, §7.3, §8, §8.1, §8.2, §9
- `build/NCode.Jose.Boundary.targets` (`NCodeGroup/Jose` branch `main` at cf092a2, read 2026-12-12)
- `dotnet/runtime` branch `release/10.0`, `src/libraries/System.Net.Http/src/System/Net/Http/HttpClient.cs` and
  `StreamContent.cs`, read 2026-12-12
- `dotnet/runtime` branch `release/10.0`, `src/libraries/Microsoft.Extensions.Http/src/HttpClientFactoryOptions.cs`,
  read 2026-12-12
- `DuendeSoftware/foss` branch `main`,
  `identity-model-oidc-client/src/IdentityModel.OidcClient.Extensions/DPoP/ProofTokenMessageHandler.cs`, read 2026-12-12
- [#129](https://github.com/NCodeGroup/Jose/issues/129) (this decision)
