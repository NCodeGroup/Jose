# 1549. The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of its own

- **Status:** Accepted (amended by 1621, 1678)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

NCodeGroup/identity's [`Directory.Build.props`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Build.props)
loads the analyzer project [`analyzers/NCode.Identity.Analyzers`](https://github.com/NCodeGroup/identity/tree/v0.7.4/analyzers/NCode.Identity.Analyzers)
in every project, with six rules (read 2026-12-05):

- NCID0001 fails the build on a field that could be an auto-property
  ([NCodeGroup/identity ADR-1486](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1486-the-repositorys-own-analyzer-project-fails-the-build-on-a-field-an-auto-property-could-replace.md)).
- NCID0002 and NCID0003 report an own async method that returns `Task` or lacks a trailing `CancellationToken`
  ([NCodeGroup/identity ADR-1496](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1496-an-analyzer-reports-an-own-async-method-that-returns-task-or-lacks-a-trailing-cancellation-token.md)).
- NCID0004 guards tenant-bound rows at the persistence layer
  ([NCodeGroup/identity ADR-1018](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1018-tenant-selection-is-shared-and-tenant-bound-rows-are-scoped-at-the-persistence-layer.md)).
- NCID0005 keeps internal surrogate keys from reaching a caller
  ([NCodeGroup/identity ADR-1517](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1517-internal-surrogate-keys-are-uuidv7-minted-in-process-behind-one-seam-and-never-reach-a-caller.md)).
- NCID0006 fails the build on a call, await or object creation nested in another call's arguments
  ([NCodeGroup/identity ADR-1522](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1522-an-analyzer-fails-the-build-on-a-call-await-or-object-creation-nested-in-another-calls-arguments.md)).

NCodeGroup/identity's [`Directory.Build.targets`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Build.targets)
adds four lists of banned APIs with the scopes of
[NCodeGroup/identity ADR-1127](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1127-every-project-builds-with-zero-warnings-and-the-familys-own-banned-apis-bind-shipping-code.md)
decisions 6 and 7: [`BannedSymbols.Encoding.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.Encoding.txt)
and [`BannedSymbols.PropertyBag.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.PropertyBag.txt)
in every project, [`BannedSymbols.Buffers.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.Buffers.txt)
in every project that is not a test project, and
[`BannedSymbols.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.txt) in shipping projects. The
same file imports
[`build/NCode.Jose.Boundary.targets`](https://github.com/NCodeGroup/identity/blob/v0.7.4/build/NCode.Jose.Boundary.targets),
which
[NCodeGroup/identity ADR-1544](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1544-the-ncode-jose-packages-reference-only-each-other-and-an-allowed-set-of-packages-and-the-build-enforces-it.md)
adds for the product's allowed packages and namespaces. Its decision 7 deletes that file and its target from
NCodeGroup/identity on the move, because the product's repository holds no NCode.Identity project to reference; the
allowed packages of its decision 2 and the namespaces of ADR-1538 decision 5 still govern the
product.

The template's own rules bind this repository already
([project-template ADR-0100](project-template/0100-warnings-are-errors-in-every-project.md),
[ADR-0102](project-template/0102-disallowed-apis-are-banned-at-build-time.md) and
[ADR-0118](project-template/0118-the-null-forgiving-operator-is-banned-outside-tests.md)), and
[`.github/instructions/csharp.instructions.md`](../../.github/instructions/csharp.instructions.md) states the
auto-property, `ValueTask` with a trailing `CancellationToken` and no-nested-call conventions in prose. No package ships
the rules NCodeGroup/identity builds from, and its analyzer mixes NCode.Identity's persistence rules with general ones.
[NCodeGroup/Buffers ADR-1003](https://github.com/NCodeGroup/Buffers/blob/v5.7.1/docs/decisions/1003-shipping-code-takes-buffers-and-encodings-through-bufferfactory-and-secureencoding.md)
keeps copies of identity's lists in the same way.

## Decision

**The product carries four of NCodeGroup/identity's analyzer rules, its encoding, buffer and property-bag bans, its
Unix-time bans and its allowed-package check, each as a copy of this repository's own, and drops the rules that guard
only NCode.Identity's code.**

1. **Analyzer.** `analyzers/NCode.Jose.Analyzers` is copied from identity's at the tag
   ([ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md)
   copies): `netstandard2.0`, `IsRoslynComponent`, `EnforceExtendedAnalyzerRules`, never packed. `Directory.Build.props`
   references it from every project but itself and its tests, with `OutputItemType="Analyzer"`,
   `ReferenceOutputAssembly="false"` and `PrivateAssets="all"`.
2. **Rules kept, as errors.** `NCJ0001` (identity's NCID0001, every project); `NCJ0002` and `NCJ0003` (NCID0002 and
   NCID0003, every project; the product's own assemblies are those named `NCode.Jose`, `NCode.Jwk`, `NCode.Jwt`,
   `NCode.Cose` or `NCode.Cwt`, or starting with one of them and `.`, and the assembly being compiled); `NCJ0006`
   (NCID0006, production code only). The number stays and the prefix is `NCJ`, so an ID names one analyzer's rule.
3. **Rules dropped.** NCID0004 and NCID0005 guard NCode.Identity's Entity Framework persistence, tenants and surrogate
   keys; the product has none, and its allowed packages exclude EF Core.
4. **Lists.** Four files at the repository root are copied with their messages citing this record.
   `BannedSymbols.Encoding.txt` and `BannedSymbols.PropertyBag.txt` bind every project, tests included (`NCode.Jwt` and
   `NCode.Jwt.Abstractions` reference `NCode.PropertyBag`). `BannedSymbols.Buffers.txt` binds every project whose name
   does not end `.Tests`. `BannedSymbols.NumericDate.txt` holds identity's two
   `DateTimeOffset.FromUnixTimeSeconds` and `DateTimeOffset.FromUnixTimeMilliseconds` bans, which throw on a
   wire-supplied NumericDate
   ([ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md)),
   and binds shipping projects only, with `NCode.Jose.Json.DateCoercion` as the way to read one.
   `Directory.Build.props` adds the first three; `Directory.Build.targets` adds the fourth where `IsPackable` is not
   `false`, the only place that value is final. An exception is a `#pragma warning disable RS0030` and `restore` pair at
   one site with its reason, as NCodeGroup/Buffers ADR-1003 decision 3 sets.
5. **Dropped from identity's `BannedSymbols.txt`.** The `JwtSecurityTokenHandler` and `JwtSecurityToken` bans steer code
   to Microsoft.IdentityModel's handler, a package outside the allowed list, so no shipping project here reaches either
   type, and the list never bound tests.
6. **Allowed-package check kept.** `build/NCode.Jose.Boundary.targets`, imported by `Directory.Build.targets`, keeps the
   `NCodeJoseAllowedPackage` list of NCodeGroup/identity ADR-1544 decision 2, with `Project` metadata for each SDK. It
   fails a shipping project (`IsPackable` not `false`) that has a `PackageReference` outside the list or outside its
   `Project`, or a `FrameworkReference`. A reference with `PrivateAssets="all"`, one the SDK adds implicitly and a
   `GlobalPackageReference` reach no consumer, so the check skips them, as identity's does. `RequireNCodeJoseNamespaces`
   stays
   ([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
   decision 5). The `NCodeJoseProject` and `NCodeJoseAllowedProject` items and the project-reference check go, because
   every project here is the product's. A check proves it, as identity's
   [`build/tests/build-guards.tests.ps1`](https://github.com/NCodeGroup/identity/blob/v0.7.4/build/tests/build-guards.tests.ps1)
   does.

The product's code and tests build clean under these lists at `v0.7.4` (read 2026-12-05), so their scopes are
identity's.

## Options considered

- **A shared package of NCode analyzers and lists.** Rejected: none exists, it needs a repository and a release line of
  its own, and identity's analyzer mixes NCode.Identity's persistence rules in.
- **The conventions in prose only.** Rejected: review misses what the analyzers catch, and the code builds clean under
  them.
- **Identity's lists unchanged.** Rejected: the legacy JWT bans steer code to a package this repository does not allow.
- **Central package management as the only list.** Rejected: a central package list names test packages too, as
  NCodeGroup/identity's [`Directory.Packages.props`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Packages.props)
  lists xunit, Moq, jose-jwt and BouncyCastle.Cryptography, so it cannot say what a shipping package may take.
- **Copies of this repository's own (chosen).**

## Consequences

- The copies stay in step with identity's by hand, as NCodeGroup/Buffers ADR-1003's do.
- A shipping package takes a dependency by adding one line to the allowed list, reviewed as such.
- Smell: an `NCID` ID here, or a shipping package depending on a package outside the list.

## References

- [NCodeGroup/identity ADR-1018](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1018-tenant-selection-is-shared-and-tenant-bound-rows-are-scoped-at-the-persistence-layer.md)
  — NCID0004's rule
- [ADR-1563](1563-a-numericdate-and-a-whole-number-a-remote-party-sends-are-read-strictly-through-the-readers-of-ncode-jose-json.md):
  A NumericDate and a whole number a remote party sends are read strictly through the readers of NCode.Jose.Json
  — the Unix-time bans
- [NCodeGroup/identity ADR-1127](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1127-every-project-builds-with-zero-warnings-and-the-familys-own-banned-apis-bind-shipping-code.md)
  — the lists and their scopes
- [ADR-1567](1567-binary-data-uses-bufferfactory-rentals-with-explicit-sensitivity-and-text-only-strict-encodings.md):
  Binary data uses BufferFactory rentals with explicit sensitivity, and text only strict encodings
  — the encoding and buffer bans
- [NCodeGroup/identity ADR-1486](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1486-the-repositorys-own-analyzer-project-fails-the-build-on-a-field-an-auto-property-could-replace.md)
  — NCID0001's rule
- [NCodeGroup/identity ADR-1496](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1496-an-analyzer-reports-an-own-async-method-that-returns-task-or-lacks-a-trailing-cancellation-token.md)
  — NCID0002's and NCID0003's rules
- [NCodeGroup/identity ADR-1517](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1517-internal-surrogate-keys-are-uuidv7-minted-in-process-behind-one-seam-and-never-reach-a-caller.md)
  — NCID0005's rule
- [NCodeGroup/identity ADR-1518](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1518-a-long-lived-openid-object-owns-a-concurrent-property-bag-and-an-operation-layers-a-child-over-its-owners.md)
  — the property-bag ban
- [NCodeGroup/identity ADR-1522](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1522-an-analyzer-fails-the-build-on-a-call-await-or-object-creation-nested-in-another-calls-arguments.md)
  — NCID0006's rule
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product's namespaces
- [NCodeGroup/identity ADR-1544](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1544-the-ncode-jose-packages-reference-only-each-other-and-an-allowed-set-of-packages-and-the-build-enforces-it.md)
  — the allowed packages
- identity's [`Directory.Build.props`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Build.props),
  [`Directory.Build.targets`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Build.targets),
  [`Directory.Packages.props`](https://github.com/NCodeGroup/identity/blob/v0.7.4/Directory.Packages.props), lists
  [`BannedSymbols.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.txt),
  [`BannedSymbols.Encoding.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.Encoding.txt),
  [`BannedSymbols.Buffers.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.Buffers.txt) and
  [`BannedSymbols.PropertyBag.txt`](https://github.com/NCodeGroup/identity/blob/v0.7.4/BannedSymbols.PropertyBag.txt),
  [`build/NCode.Jose.Boundary.targets`](https://github.com/NCodeGroup/identity/blob/v0.7.4/build/NCode.Jose.Boundary.targets)
  and the [analyzer folder](https://github.com/NCodeGroup/identity/tree/v0.7.4/analyzers/NCode.Identity.Analyzers)
- [NCodeGroup/Buffers ADR-1003](https://github.com/NCodeGroup/Buffers/blob/v5.7.1/docs/decisions/1003-shipping-code-takes-buffers-and-encodings-through-bufferfactory-and-secureencoding.md)
  — the copies of identity's lists
- [project-template ADR-0100](project-template/0100-warnings-are-errors-in-every-project.md) — warnings are errors
- [project-template ADR-0102](project-template/0102-disallowed-apis-are-banned-at-build-time.md) — banned APIs
- [project-template ADR-0118](project-template/0118-the-null-forgiving-operator-is-banned-outside-tests.md) — the
  null-forgiving ban
- [ADR-1548](1548-the-products-code-arrives-as-a-copy-of-ncodegroup-identity-at-a-release-tag-and-its-history-stays-there.md):
  The product's code arrives as a copy of NCodeGroup/identity at a release tag, and its history stays there
  — how the code arrives
- [#4](https://github.com/NCodeGroup/Jose/issues/4) (this decision)
