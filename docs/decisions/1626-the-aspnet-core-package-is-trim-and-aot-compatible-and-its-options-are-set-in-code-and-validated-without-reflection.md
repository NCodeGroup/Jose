# 1626. The ASP.NET Core package is trim and AOT compatible, and its options are set in code and validated without reflection

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

`IsAotCompatible` set to `true` defaults `IsTrimmable`, `EnableTrimAnalyzer`, `EnableSingleFileAnalyzer` and
`EnableAotAnalyzer` to `true` (Microsoft Learn, Native AOT deployment overview, read 2026-12-12), and a warning fails
the build ([project-template ADR-0100](project-template/0100-warnings-are-errors-in-every-project.md)). #138 and #139
have every shipping package set it, and a package neither of them names sets it in the story that creates it.

Microsoft Learn's ASP.NET Core support for Native AOT lists JWT authentication as supported and minimal APIs as partly
supported (read 2026-12-12). The `Map*` overloads that take a `Delegate` carry `RequiresUnreferencedCode` and
`RequiresDynamicCode`, and those that take a `RequestDelegate` carry neither
(`src/Http/Routing/src/Builder/EndpointRouteBuilderExtensions.cs`, `dotnet/aspnetcore` branch `release/10.0`, read
2026-12-12); the request delegate generator of
[project-template ADR-0120](project-template/0120-request-delegates-are-generated-at-compile-time.md) runs only in a
project of the Web SDK. `AddScheme<TOptions, THandler>` marks `THandler` with
`DynamicallyAccessedMembers(PublicConstructors)`, and `AuthenticationHandler` resolves `EventsType` from the request's
services (`src/Security/Authentication/Core/src/AuthenticationHandler.cs` and `AuthenticationBuilder.cs`,
`dotnet/aspnetcore` branch `release/10.0`, read 2026-12-12).

Configuration binding by reflection is `RequiresUnreferencedCode`, and the configuration binding source generator,
`EnableConfigurationBindingGenerator`, binds in the project that calls the binder (Microsoft Learn, Compile-time
configuration source generation, read 2026-12-12). `ValidateDataAnnotations` is `RequiresUnreferencedCode`
(`src/libraries/Microsoft.Extensions.Options.DataAnnotations/src/OptionsBuilderDataAnnotationsExtensions.cs`,
`dotnet/runtime` branch `release/10.0`, read 2026-12-12); the product validates options with hand-written
`IValidateOptions<T>` classes registered with `ValidateOnStart()`, such as `JoseSerializerOptionsValidator`.
[Project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)
decision 2 has a library bind only its own section. A `JwtValidationParameters` holds keys, requirements and
delegates, which no configuration binder builds.

## Decision

**`NCode.Jwt.AspNetCore` sets `IsAotCompatible` in the story that creates it and fixes every finding in code; its
endpoint is a `RequestDelegate`, its JSON is written without reflection, and its options are set in code, bound from
no configuration and validated by a hand-written validator.**

1. **The property.** `NCode.Jwt.AspNetCore`
   ([ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md))
   sets `IsAotCompatible` to `true` in #126; a finding is fixed in code, never suppressed, and no public member
   carries `RequiresUnreferencedCode` or `RequiresDynamicCode`.
2. **The endpoint.** `MapJsonWebKeySet` maps a `RequestDelegate`
   ([ADR-1625](1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md)),
   never a `Delegate` that the request delegate factory binds.
3. **JSON.** The JWK Set is written by `JsonWebKeySet.ToJsonString()` and the 503 body
   ([ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md))
   by a `Utf8JsonWriter`; no `JsonSerializer` call goes without a `JsonTypeInfo`.
4. **Options set in code.** `AddJwtAuthentication` and `MapJsonWebKeySet` take an `Action<T>`; the package binds no
   `IConfiguration` and calls no `ConfigurationBinder`. `JwtAuthenticationOptions` holds a `JwtValidationParameters`, so
   a host binds a settings type of its own, through the configuration binding generator where it publishes with AOT,
   and copies the values in its action.
5. **Validation without reflection.** `JwtAuthenticationOptions` is checked by a hand-written
   `IValidateOptions<JwtAuthenticationOptions>` registered with `ValidateOnStart()`
   ([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
   decision 4), and no options type of the package carries a data annotation.
6. **No type made by reflection.** No option holds a `Type` that the package creates with `Activator` or
   `ActivatorUtilities`; the `EventsType` of `AuthenticationSchemeOptions` names a service the host registers, which
   the handler resolves.
7. **What the build can't see.** The analyzers judge this package's code and the annotations of what it calls; a
   reflection the core packages hold without an annotation shows when an application publishes, and #138 and #139 make
   those packages compatible.

## Options considered

- **(a) The property left out until #139.** Rejected: #138 has a package it doesn't name take it in the story that
  creates it, and a finding costs more to fix once other code depends on it.
- **(b) `ValidateDataAnnotations`.** Rejected: it is `RequiresUnreferencedCode`.
- **(c) Options bound from a configuration section the package names.** Rejected: a `JwtValidationParameters` can't be
  bound, and binding by reflection is `RequiresUnreferencedCode`.
- **(d) The endpoint mapped with a lambda.** Rejected: those overloads are `RequiresDynamicCode`, and a library gets no
  generated delegate.
- **(e) Trim and AOT compatible, configured in code.** Chosen.

## Consequences

- A native AOT application authenticates with the scheme and publishes keys without a warning from this package.
- Smell: an `UnconditionalSuppressMessage` in the package, a `Delegate` endpoint, a `JsonSerializer` call without type
  information, or an `IConfiguration` parameter.

## References

- [ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md):
  ASP.NET Core support is the opt-in package NCode.Jwt.AspNetCore, the only package that references ASP.NET Core
  — the package
- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the
  Authorization header
  — the scheme and its options validation
- [ADR-1624](1624-a-failed-bearer-token-is-challenged-with-invalid-token-alone-and-a-key-source-outage-is-answered-with-503.md):
  A failed bearer token is challenged with invalid_token alone, and a key source outage is answered with 503
  — challenges and the 503 body
- [ADR-1625](1625-a-jwk-set-is-published-by-an-endpoint-of-the-same-package-with-its-own-media-type-a-configured-max-age-and-an-etag.md):
  A JWK Set is published by an endpoint of the same package with its own media type, a configured max-age and an ETag
  — the JWK Set endpoint
- [project-template ADR-0100](project-template/0100-warnings-are-errors-in-every-project.md) — a warning fails the build
- [project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md) — a
  library binds only its own section
- [project-template ADR-0120](project-template/0120-request-delegates-are-generated-at-compile-time.md) — request
  delegates generated at compile time
- `src/Http/Routing/src/Builder/EndpointRouteBuilderExtensions.cs` (`dotnet/aspnetcore` branch `release/10.0`, read
  2026-12-12)
- `src/Security/Authentication/Core/src/AuthenticationBuilder.cs` and `AuthenticationHandler.cs` (`dotnet/aspnetcore`
  branch `release/10.0`, read 2026-12-12)
- Microsoft Learn, read 2026-12-12: Native AOT deployment overview; ASP.NET Core support for Native AOT; Compile-time
  configuration source generation
- `src/libraries/Microsoft.Extensions.Options.DataAnnotations/src/OptionsBuilderDataAnnotationsExtensions.cs`
  (`dotnet/runtime` branch `release/10.0`, read 2026-12-12)
- [#125](https://github.com/NCodeGroup/Jose/issues/125) (this decision)
