# 1635. Metrics and traces use System.Diagnostics alone, each package's meter comes from the host's IMeterFactory, and its activity source is static

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

Microsoft Learn's Creating Metrics (read 2026-12-13) advises code that is not designed for use in a dependency injection
container to create its `Meter` once and store it in a static variable, while "for usage in DI-aware libraries static
variables are considered an anti-pattern". Code that uses dependency injection creates its `Meter` with `IMeterFactory`.
Hosts register `IMeterFactory` from .NET 8, and `AddMetrics()` registers it in any `IServiceCollection`. The factory
keeps the meters of different service collections apart even under one name, so tests that run in parallel observe only
their own measurements, and it disposes the meters it creates with the container.

Microsoft Learn's Distributed tracing instrumentation (read 2026-12-13) creates an `ActivitySource` once and keeps it in
a static variable, and `StartActivity` returns null when no listener records the activity. An activity source has no
factory ([project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) decision 1).

Every package targets `net10.0`, whose shared framework holds `System.Diagnostics.Metrics` and `ActivitySource`, so
neither needs a package reference. [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md)
decision 5 has a package that records a metric or a trace do so through them, in a change with a record of its own.
[ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
decision 6's allowed list, in `build/NCode.Jose.Boundary.targets`, admits
`Microsoft.Extensions.DependencyInjection.Abstractions`, `Microsoft.Extensions.Options`,
`Microsoft.Extensions.Primitives`, `Microsoft.Extensions.Logging` and `Microsoft.Extensions.Logging.Abstractions` to
every package, and no `OpenTelemetry` package.

`AddMetrics()` is in the package `Microsoft.Extensions.Diagnostics`, which depends on
`Microsoft.Extensions.Configuration`, `Microsoft.Extensions.Diagnostics.Abstractions` and
`Microsoft.Extensions.Options.ConfigurationExtensions` (nuget.org, version 10.0.0, read 2026-12-13).

Every service an operation runs in is an internal class that the package's registration method adds to the container,
such as `JoseSerializer`, which `AddJoseLibrary()` registers as `IJoseSerializer`
(`src/NCode.Jose/DefaultRegistration.cs`), `DefaultJwtValidator`, `DefaultCoseSerializer` and
`DefaultJsonWebKeySetSource`.

NCode.Secrets records each remote key call through a static `ActivitySource` and a static `Meter`, both named
`NCode.Secrets`, superseding project-template ADR-0113 decision 2's meter from `IMeterFactory` for those calls, because
a remote key is data that no container creates ([NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md),
at `v1.1.0`, read 2026-12-13).

`DiagnosticSource.Write(string, object?)` and `DiagnosticSource.Write<T>(string, T)` carry `RequiresUnreferencedCode`
(`src/libraries/System.Diagnostics.DiagnosticSource/src/System/Diagnostics/DiagnosticSource.cs`, `dotnet/runtime` branch
`release/10.0`, read 2026-12-13). Microsoft Learn's Trimming options (read 2026-12-13): `MetricsSupport` set to false
removes support for `System.Diagnostics.Metrics` instrumentation. `NCode.Jwt.AspNetCore` sets `IsAotCompatible`
([ADR-1626](1626-the-aspnet-core-package-is-trim-and-aot-compatible-and-its-options-are-set-in-code-and-validated-without-reflection.md)),
and #138 and #139 have the other packages set it.

`Microsoft.Extensions.Diagnostics.Testing`, which `Directory.Packages.props` pins for the tests, provides
`MetricCollector<T>`, which reads one instrument of one `IMeterFactory`. It depends on
`Microsoft.Extensions.Telemetry.Abstractions`, `Microsoft.Extensions.Logging` and
`Microsoft.Extensions.Options.ConfigurationExtensions`, not on `Microsoft.Extensions.Diagnostics` (nuget.org, version
10.0.0, read 2026-12-13).

## Decision

**A package records metrics and traces through `System.Diagnostics.Metrics` and `ActivitySource` alone: its meter comes
from the `IMeterFactory` the host registered, it records no measurement where the host registered none, and its
activity source is static.**

1. **The API.** `Meter`, `Histogram<T>`, `Counter<T>`, `InstrumentAdvice<T>` and `TagList` of
   `System.Diagnostics.Metrics`, and `ActivitySource` and `Activity` of `System.Diagnostics`. No shipping package
   references an `OpenTelemetry` package, `Microsoft.Extensions.Diagnostics` or
   `Microsoft.Extensions.Telemetry.Abstractions`, and none calls a `DiagnosticListener`, `DiagnosticSource.Write` or an
   `EventSource`.
2. **One metrics class per package.** Each package that records has one internal sealed class, `JoseMetrics` in
   `NCode.Jose`, `JwtMetrics` in `NCode.Jwt`, `SdJwtMetrics` in `NCode.Jwt.SdJwt`, `CoseMetrics` in `NCode.Cose`,
   `CwtMetrics` in `NCode.Cwt` and `DiscoveryMetrics` in `NCode.Jose.Discovery`, which the package's registration method
   adds with `TryAddSingleton`. It creates every instrument of the package and holds its activity source; a call site
   calls its methods, never a `Meter` or `ActivitySource` member (project-template ADR-0113 decision 2).
3. **The meter.** The metrics class takes the container's `IMeterFactory` through `GetService`, never
   `GetRequiredService`, and creates the package's meter with `IMeterFactory.Create` under the name
   [ADR-1636](1636-each-package-names-its-meter-and-activity-source-after-itself-and-its-instruments-attributes-and-spans-in-opentelemetrys-dotted-style.md)
   gives. Where the container holds no factory, it creates no meter and records no measurement. No package calls a
   `Meter` constructor or `AddMetrics()`. A host built with `Host.CreateApplicationBuilder` or
   `WebApplication.CreateBuilder` has the factory; a host that builds its own `ServiceCollection` calls `AddMetrics()`.
4. **The activity source.** One static `ActivitySource` per package, a static property of its metrics class, named as
   ADR-1636 says; a span starts whether or not the container holds a factory.
5. **Tests.** A test registers the factory with `AddMetrics()` of `Microsoft.Extensions.Diagnostics`, a test-only
   reference pinned on the band (ADR-1559 decision 3), and reads each instrument with a `MetricCollector<T>` over that
   container's factory, so it sees only its own measurements; it reads spans with an `ActivityListener` and keeps only
   those under a parent activity it started (project-template ADR-0114).
6. **Trim and AOT.** The instrumentation calls no member that carries `RequiresUnreferencedCode` or
   `RequiresDynamicCode` and passes only strings as tag values, never an object a listener reads by reflection, so it
   adds no finding to a package that sets `IsAotCompatible`. An application that sets `MetricsSupport` to false trims
   the metrics away, and the packages record no measurement and throw nothing.

## Options considered

- **(a) A static `Meter` per package, as NCode.Secrets ADR-1599 has for its remote calls.** Rejected: every operation
  of this product runs in a service the container creates, Learn calls a static an anti-pattern in a library built for
  dependency injection, and tests running in parallel would share one meter, whose measurements a bounded attribute
  can't tell apart.
- **(b) `IMeterFactory` required, each package calling `AddMetrics()`.** Rejected: `Microsoft.Extensions.Diagnostics`
  brings `Microsoft.Extensions.Configuration` and `Microsoft.Extensions.Options.ConfigurationExtensions` to every
  consumer, and neither is on ADR-1549 decision 6's allowed list.
- **(c) A static meter where the container holds no factory.** Rejected: two paths for one instrument, and the static
  one brings back option (a)'s shared measurements.
- **(d) The OpenTelemetry API.** Rejected: ADR-1559 decision 5 and ADR-1549 decision 6 refuse it, and project-template
  ADR-0113 decision 5 leaves the SDK to the host.
- **(e) `System.Diagnostics` alone, a meter from the host's factory and a static source.** Chosen.

## Consequences

- A host on the generic host or ASP.NET Core sees the product's metrics without a call of its own; a host that builds
  its own container calls `AddMetrics()`, which the guide's observability section (#135) says.
- Smell: a `Meter` constructor call or a static `Meter` in a package, `GetRequiredService<IMeterFactory>()`, an
  `OpenTelemetry` or `Microsoft.Extensions.Diagnostics` reference in a shipping project, or a `DiagnosticSource.Write`
  call.

## References

- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the allowed package list
- [ADR-1559](1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md):
  The product carries NCodeGroup/identity's logging-generator, runtime-band and packing-folder guards, and drops its
  OpenTelemetry guard
  — metrics and traces through `System.Diagnostics`, in a change with a record of its own
- [ADR-1626](1626-the-aspnet-core-package-is-trim-and-aot-compatible-and-its-options-are-set-in-code-and-validated-without-reflection.md):
  The ASP.NET Core package is trim and AOT compatible, and its options are set in code and validated without reflection
  — trim and AOT compatibility
- [ADR-1636](1636-each-package-names-its-meter-and-activity-source-after-itself-and-its-instruments-attributes-and-spans-in-opentelemetrys-dotted-style.md):
  Each package names its meter and activity source after itself, and its instruments, attributes and spans in
  OpenTelemetry's dotted style
  — the names
- [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) — one
  owner per signal
- [project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) — one activity source
  named like its meter
- [NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)
  — remote key calls, at `v1.1.0` (read 2026-12-13)
- `build/NCode.Jose.Boundary.targets` and `src/NCode.Jose/DefaultRegistration.cs`
- `src/libraries/System.Diagnostics.DiagnosticSource/src/System/Diagnostics/DiagnosticSource.cs` (`dotnet/runtime`
  branch `release/10.0`, read 2026-12-13)
- Microsoft Learn, read 2026-12-13: Creating Metrics; Distributed tracing instrumentation; Trimming options
- nuget.org, version 10.0.0, read 2026-12-13: `Microsoft.Extensions.Diagnostics`;
  `Microsoft.Extensions.Diagnostics.Testing`
- [#134](https://github.com/NCodeGroup/Jose/issues/134) (this decision)
