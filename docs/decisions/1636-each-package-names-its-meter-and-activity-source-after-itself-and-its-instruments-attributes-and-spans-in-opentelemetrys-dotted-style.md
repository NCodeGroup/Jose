# 1636. Each package names its meter and activity source after itself, and its instruments, attributes and spans in OpenTelemetry's dotted style

- **Status:** Accepted (amended by 1655)
- **Date:** 2026-12-13
- **Deciders:** NCode Group

## Context

Microsoft Learn's Creating Metrics (read 2026-12-13) has a meter's name unique, an assembly or namespace name being a
good choice, based on the assembly that defines it. A library or subcomponent often creates its own meter, so an
application can turn groups of metrics on and off apart. Instrument and tag names follow OpenTelemetry's naming
guidelines: lowercase dotted hierarchical names with `_` between the words of one element. An instrument's name is
unique on its own, since not every tool keeps the meter's name. A tag name reused across metrics keeps one meaning and
one set of legal values. Units are UCUM, with braces for an annotation such as `{hat}`, and time is recorded in seconds
as a floating-point value.

Microsoft Learn's Distributed tracing instrumentation (read 2026-12-13) has a source's name unique and hierarchical,
based on the assembly that defines it.

OpenTelemetry .NET's `AddMeter` and `AddSource` accept a wildcard, `*` matching zero or more characters, such as
`AddMeter("Abc.*")` (`docs/metrics/customizing-the-sdk/README.md` and `docs/trace/customizing-the-sdk/README.md`,
`open-telemetry/opentelemetry-dotnet` branch `main`, read 2026-12-13).

[project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md)
decisions 2 and 3 name a meter after its project as a public constant sharing one root, instruments
`{product}.{area}.{name}`, durations in seconds (`s`) and counts with an annotation, and keep an OpenTelemetry
attribute's own name (`error.type`).
[ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) decision 3 names a span after the
histogram it mirrors without `.duration`, and the catalog lists each. NCode.Secrets names its meter and source
`NCode.Secrets` through `SecretsTelemetry.MeterName` and `SecretsTelemetry.ActivitySourceName`, its histogram
`ncode.secrets.remote_key.call.duration` and its span `ncode.secrets.remote_key.call`
([NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md),
at `v1.1.0`).

The product's packages are named for the specifications they implement, each with its name as its root namespace
([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)).

## Decision

**Each package that records names its meter and its activity source after itself, through a public `<Prefix>Telemetry`
class; its instruments start with that name in lowercase, with the words of an element such as `SdJwt` joined by `_`,
its spans are its histograms' names without `.duration`, and its attributes come from one product vocabulary.**

1. **Meter and source.** One row per package:

   | Package | Constants class | Meter and source name | Instrument prefix |
   | --- | --- | --- | --- |
   | `NCode.Jose` | `NCode.Jose.JoseTelemetry` | `NCode.Jose` | `ncode.jose.` |
   | `NCode.Jwt` | `NCode.Jwt.JwtTelemetry` | `NCode.Jwt` | `ncode.jwt.` |
   | `NCode.Jwt.SdJwt` | `NCode.Jwt.SdJwt.SdJwtTelemetry` | `NCode.Jwt.SdJwt` | `ncode.jwt.sd_jwt.` |
   | `NCode.Cose` | `NCode.Cose.CoseTelemetry` | `NCode.Cose` | `ncode.cose.` |
   | `NCode.Cwt` | `NCode.Cwt.CwtTelemetry` | `NCode.Cwt` | `ncode.cwt.` |
   | `NCode.Jose.Discovery` | `NCode.Jose.Discovery.DiscoveryTelemetry` | `NCode.Jose.Discovery` | `ncode.jose.discovery.` |

   Each class is `public static` and holds `public const string MeterName` and `public const string ActivitySourceName`,
   both the package's name, as `SecretsTelemetry` does.
2. **Subscribing.** `AddMeter("NCode.*")` and `AddSource("NCode.*")` take every package of the product, and
   NCode.Secrets' meter and source too; a host that wants one family adds that family's constant.
3. **Instruments.** A duration histogram is `<prefix><operation>.duration`, the operation a lowercase verb such as
   `sign` or `validate`; a counter is `<prefix><plural noun>`, such as `ncode.jose.discovery.lookups`; the words of one
   element, one of the meter's name included, are joined by `_`, as in the `SdJwt` of `NCode.Jwt.SdJwt` and the `sd_jwt`
   of `ncode.jwt.sd_jwt.`.
   [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
   lists them.
4. **Units.** A duration is a `Histogram<double>` in `s`; a counter is a `Counter<long>` whose unit is an annotation of
   what it counts, such as `{lookup}`.
5. **Spans.** A span is named after the histogram it mirrors without `.duration`, such as `ncode.jose.sign`, and is of
   kind `Internal`.
6. **Attributes.** `error.type` keeps OpenTelemetry's name; `ncode.jose.outcome` is the outcome of every operation of
   every package; an attribute whose values come from one family's registry takes that family's prefix:
   `ncode.jose.algorithm` (a JOSE `alg`), `ncode.jose.encryption_algorithm` (a JOSE `enc`), `ncode.cose.algorithm` (a
   COSE algorithm's name) and `ncode.cose.message_type`; an attribute of one package's own takes its instrument prefix,
   such as `ncode.jose.discovery.document`. A name has one meaning and one set of values wherever it appears.
7. **The catalog.** [metrics.md](../metrics.md) lists every meter, instrument, span and attribute with its values,
   changed in the story that adds or renames one (project-template ADR-0113 decision 6); a name is a contract that
   dashboards and alerts read.

## Options considered

- **(a) One meter and source, `NCode.Jose`, for the whole product.** Rejected: a host can't turn one family on apart
  from the others, as Learn advises, and the constant would need a package every family references.
- **(b) A product prefix on every instrument, such as `ncode.jose.jwt.validate.duration`.** Rejected: the name would not
  start with its meter's name, so it would not show which package records it.
- **(c) Span names in OpenTelemetry's `{operation} {target}` style, such as `sign ES256`.** Rejected: project-template
  ADR-0114 decision 3 names a span after its histogram, and an algorithm in a span name gives each algorithm a span name
  of its own.
- **(d) Each attribute under the prefix of the package that records it, such as `ncode.jwt.algorithm`.** Rejected: the
  one JOSE `alg` vocabulary would carry three names.
- **(e) Names per package in OpenTelemetry's style, attributes per vocabulary.** Chosen.

## Consequences

- A dashboard of one family selects its meter, and a host turns all of them on with one wildcard.
- Smell: a meter, source or instrument name written as a literal outside its constants class or metrics class, one
  attribute name for two vocabularies, or a name the catalog lacks.

## References

- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the packages' names
- [ADR-1635](1635-metrics-and-traces-use-system-diagnostics-alone-each-packages-meter-comes-from-the-hosts-imeterfactory-and-its-activity-source-is-static.md):
  Metrics and traces use System.Diagnostics alone, each package's meter comes from the host's IMeterFactory, and its
  activity source is static
  — the API and the meter's source
- [ADR-1637](1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md):
  Each token and cryptographic operation records one duration histogram and one span, tagged with its algorithm and
  outcome
  — what is recorded
- [project-template ADR-0113](project-template/0113-metrics-have-one-owner-per-signal-and-bounded-dimensions.md) — one
  owner per signal
- [project-template ADR-0114](project-template/0114-one-activity-source-named-like-its-meter.md) — one activity source
  named like its meter
- [NCode.Secrets ADR-1599](https://github.com/NCodeGroup/Secrets/blob/v1.1.0/docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)
  — the names of the remote key signals, at `v1.1.0` (read 2026-12-13)
- `docs/metrics/customizing-the-sdk/README.md` and `docs/trace/customizing-the-sdk/README.md`
  (`open-telemetry/opentelemetry-dotnet` branch `main`, read 2026-12-13)
- Microsoft Learn, read 2026-12-13: Creating Metrics; Distributed tracing instrumentation
- [#134](https://github.com/NCodeGroup/Jose/issues/134) (this decision)
