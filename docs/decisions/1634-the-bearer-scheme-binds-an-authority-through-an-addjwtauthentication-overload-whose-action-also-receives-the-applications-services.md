# 1634. The Bearer scheme binds an authority through an AddJwtAuthentication overload whose action also receives the application's services

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group
- **Amends:** 1622

## Context

[ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
decision 2 registers the scheme with
`AddJwtAuthentication(builder, jwtLibrary, [authenticationScheme,] Action<JwtAuthenticationOptions> configureOptions)`,
and the C# conventions (`.github/instructions/csharp.instructions.md`, Public API) have a configuration callback take
one growable type, never extra parameters, so that a setting added later is a property.

A scheme that validates tokens against an authority takes its keys from the provider metadata source that
`NCode.Jose.Discovery` registers for the authority's issuer. The source is a service of the application: only
`NCode.Jose.Discovery` creates one (`AddProviderMetadataSource`) and binds it to a validation policy
(`UseProviderMetadataSources`), and
[ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md)
decision 4 lets `NCode.Jwt.AspNetCore` reference `NCode.Jose.Discovery.Abstractions` and never that implementation. An
`Action<JwtAuthenticationOptions>` holds the options alone, so it can't resolve the source.

[ADR-1633](1633-dpop-proofs-are-added-to-httpclient-requests-by-a-handler-of-the-opt-in-package-ncode-jose-dpop-http-which-retries-once-for-a-nonce.md)
decision 3 hands a `Func<IServiceProvider, …>` the application's services for a value that a service provides.

## Decision

**`AddJwtAuthentication` has two overloads whose action takes the application's `IServiceProvider` after the options, so
a host binds the provider metadata source of an authority to the scheme in one call.**

1. **Overloads.** `AddJwtAuthentication(this AuthenticationBuilder builder, IServiceBuilder<JwtLibrary> jwtLibrary,
   Action<JwtAuthenticationOptions, IServiceProvider> configureOptions)`, and an overload with
   `string authenticationScheme` before `configureOptions`. They add to ADR-1622 decision 2's two overloads and change
   neither. Each returns the `AuthenticationBuilder`.
2. **When the action runs.** The action runs when the scheme's options are built, with the application's services, and
   the options are validated when the host starts, as for the other overloads
   ([ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md)
   decision 4). The options are still set in code
   ([ADR-1626](1626-the-aspnet-core-package-is-trim-and-aot-compatible-and-its-options-are-set-in-code-and-validated-without-reflection.md)
   decision 4).
3. **Only the services.** The second parameter is the application's services and never another setting: a setting the
   scheme gains is a property of `JwtAuthenticationOptions`, as the conventions have it.
4. **Amends.** This record amends ADR-1622 decision 2, which names the one-parameter callback alone.

A host registers the authority's source, whose `Issuer` is the authority, and binds it:

```csharp
jose.AddDiscoveryLibrary().AddProviderMetadataSource("authority", options => options.Issuer = "https://issuer.example");
services
    .AddAuthentication(JwtAuthenticationDefaults.AuthenticationScheme)
    .AddJwtAuthentication(jwt, (options, serviceProvider) =>
    {
        var authority = serviceProvider.GetRequiredKeyedService<IProviderMetadataSource>("authority");
        options.ValidationParameters.UseProviderMetadataSources(authority);
    });
```

## Options considered

- **(a) An `Authority` property on `JwtAuthenticationOptions`.** Rejected: the package creates no source, since that is
  `NCode.Jose.Discovery`'s alone (ADR-1621 decision 4), so a property needs a factory contract that the discovery
  abstractions lack, or a copy of the issuer key resolver in this package.
- **(b) The host's own `AddOptions<JwtAuthenticationOptions>(scheme).Configure<IServiceProvider>(...)`.** Rejected: it
  splits one scheme's options over two registrations under a repeated scheme name.
- **(c) The services as a second parameter of the existing overloads' action.** Rejected: it changes the callback of
  ADR-1622 decision 2 for every host, though only a host that binds an authority needs the services.
- **(d) Overloads whose action also takes the services.** Chosen: the existing overloads stay as they are, and the
  conventions' rule gives way for the services alone.

## Consequences

- A host binds an authority with no key of its own, and a source it registers is the one the scheme validates against.
- A call that passes a bare `null` for the action is ambiguous between the two action types (CS0121); a caller casts it.
- A host that has no need of its services keeps the one-parameter overloads.

## References

- [ADR-1622](1622-the-bearer-scheme-validates-through-ijwtvalidator-under-a-stated-policy-and-reads-its-token-only-from-the-authorization-header.md):
  The Bearer scheme validates through IJwtValidator under a stated policy and reads its token only from the
  Authorization header
  — the registration (amended)
- [ADR-1621](1621-aspnet-core-support-is-the-opt-in-package-ncode-jwt-aspnetcore-the-only-package-that-references-aspnet-core.md):
  ASP.NET Core support is the opt-in package NCode.Jwt.AspNetCore, the only package that references ASP.NET Core
  — the package's references
- [ADR-1626](1626-the-aspnet-core-package-is-trim-and-aot-compatible-and-its-options-are-set-in-code-and-validated-without-reflection.md):
  The ASP.NET Core package is trim and AOT compatible, and its options are set in code and validated without reflection
  — options set in code
- [ADR-1633](1633-dpop-proofs-are-added-to-httpclient-requests-by-a-handler-of-the-opt-in-package-ncode-jose-dpop-http-which-retries-once-for-a-nonce.md):
  DPoP proofs are added to HttpClient requests by a handler of the opt-in package NCode.Jose.DPoP.Http, which retries
  once for a nonce
  — a `Func<IServiceProvider, …>` for a value a service provides
- `src/NCode.Jwt.AspNetCore/JwtAuthenticationRegistration.cs`
- [#128](https://github.com/NCodeGroup/Jose/issues/128) (this decision)
