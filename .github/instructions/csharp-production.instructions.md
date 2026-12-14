---
description: NCode.Jose's own C# conventions for production code, beside the project template's
applyTo: "src/**/*.cs"
---

# NCode.Jose C# Conventions

NCode.Jose's own rules for its production code, the `.cs` files under `src/`. The project template's [`csharp.instructions.md`](csharp.instructions.md) holds the general C# conventions and applies to every `.cs` file; this file holds what NCode.Jose adds to them, and where the two differ, this file wins. The reasons behind each rule are in the decision record it links, in [`docs/decisions/`](../../docs/decisions/README.md).

## Dates and Times

- Parse a date or time string only through `NCode.Jose.Json.DateCoercion`, with `DateCoercion.TryParseDateTimeOffset` or `DateCoercion.TryParseDateTime`, never with a hand-rolled `DateTime.TryParse` or `DateTimeOffset.TryParse`. `DateCoercion` is the product's one date and time policy: lenient, in the invariant culture, a zone-less value read as UTC, an explicit offset kept, and an instant outside the `DateTimeOffset` range failing instead of clamping, so every package accepts the same formats and produces the same values. Apply it only to a value declared to be a date, such as by a `#dateTime` claim value type or a date-typed target, and never to test whether an arbitrary string looks like a date: lenient parsing reads `"1.2"` and `"10:30"` as dates and would rewrite them, so a decoded JSON string claim stays a verbatim `ClaimValueTypes.String`. See [ADR-1122](../../docs/decisions/1122-jwt-claim-values-map-to-and-from-json-by-their-declared-type-alone.md).

## Trimming and Native AOT

- Every package under `src/` sets `IsAotCompatible` to `true`, and a trim or AOT finding is fixed in code, never suppressed. Every `JsonSerializer` call passes a `JsonTypeInfo`, from a source-generated context or from `GetTypeInfo` of the options in play after `MakeReadOnly()`, never the options alone; a type NCode.Jose writes or reads through `JoseSerializerOptions.JsonSerializerOptions` is listed in `JoseJsonSerializerContext`. See [ADR-1647](../../docs/decisions/1647-every-shipping-package-is-trim-and-aot-compatible-unless-its-readme-says-otherwise-and-json-type-information-comes-from-the-options-resolver.md).

## Async

- Every `await` in a package under `src/`, in a lambda included, takes `ConfigureAwait(false)`, and an `await using` disposes through it from a local of its own: hold the disposable in a local, then write `await using var <local>Disposal = <local>.ConfigureAwait(false);`. `.editorconfig` makes CA2007 an error for `src/**/*.cs`, and `dotnet format analyzers <project file> --diagnostics CA2007 --severity warn` appends the call. `NCode.Jwt.AspNetCore` runs only under ASP.NET Core and awaits without it, and CA2007 is off there. See [ADR-1662](../../docs/decisions/1662-every-await-under-src-takes-configureawait-false-which-ca2007-enforces-except-in-the-aspnet-core-package.md).
