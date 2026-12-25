# 1591. The API map takes the toolchain's schema and is drawn by its ApiMap component

- **Status:** Superseded by 1719
- **Date:** 2026-12-10
- **Deciders:** NCode Group
- **Amends:** 1570

## Context

[ADR-1570](1570-every-csharp-sample-in-the-readmes-and-on-the-site-is-a-compiled-test-and-the-api-map-is-generated-from-the-packages.md)
decision 5 has `ApiMapTests` write `docs/site/_components/data/api-map.json`, one list of types per package with each
type's kind, namespace and summary, and has the site's own `docs/site/_components/ApiMap.astro` draw it.

The NCodeGroup/docs toolchain, from its v0.26.0 release on, ships an `ApiMap` component of its own and owns that path
([its CONTRACT.md](https://github.com/NCodeGroup/docs/blob/v0.26.0/CONTRACT.md), section 7, read 2026-12-10): before
Astro starts, it checks any `_components/data/api-map.json` against `schema/api-map.schema.json`, `{ groups, entries }`
whose entries each carry an id, a group, a type, a member, signatures, a summary and the page that explains it, and it
stops the build on a file under `_components/` named for a component it ships, `ApiMap` among them
([its ADR-1026](https://github.com/NCodeGroup/docs/blob/v0.26.0/docs/decisions/1026-a-sites-navigation-has-one-shape-and-a-site-cannot-replace-a-part-the-toolchain-ships.md)).
An entry's optional `package` key is there for a site's own check of its public API.

## Decision

**`ApiMapTests` writes `docs/site/_components/data/api-map.json` in the toolchain's schema, and the toolchain's
`ApiMap` component draws it; the site has no API map component of its own.** It amends ADR-1570 decision 5 only in the
file's shape and the component that draws it: the map still lists every public type of every package, generated from
the assemblies and their XML documentation, and the test still fails when the file differs.

1. Each package is a group, whose id is the package name in lower case with hyphens and whose title is the package name.
   `reference/api-map.mdx` draws each with `<ApiMap group="<id>" />`, and `ApiMapTests` checks that it does.
2. Each public type is one entry, with `member` set to `null`, in the group of its package. Its id is its namespace
   and name in lower case with hyphens, such as `ncode-jose-secrets-collections-isecretkeycollection`.
3. Its `signatures` are two lines of C#: the file-scoped namespace declaration, `namespace <namespace>;`, and the type's
   declaration without its base types, such as `public sealed class ExportedPublicKey`, or, for a delegate, with its
   return type and parameters. The kind keyword carries `static`, `abstract` or `sealed` as the type declares it.
4. Its `page` is the guide that explains its package's types: Keys for the key model and `NCode.Jwk`, Sign and verify a
   JWS for the JOSE packages, Issue and validate a JWT, SD-JWT, and COSE and CWT for theirs, and the API map itself for
   `NCode.Jose.Json` and `NCode.Jose.Time`, which have no guide of their own.
5. Every entry carries `package`, the package's name. The file names the toolchain's schema in `$schema`.

## Options considered

- Keep the site's own map in another file and under another component name. Rejected: it works around the toolchain's
  rule that a site doesn't replace a part it ships, and leaves two components drawing the same kind of table.
- A hand-written map of members, in the toolchain's shape, as NCodeGroup/Buffers keeps. Rejected for the reasons
  ADR-1570 gives: about 2,400 lines of public API, each with a summary that repeats the XML documentation.
- The generated map of types, written in the toolchain's shape (chosen).

## Consequences

- The toolchain's build rejects a map whose entry names a page the site doesn't have, or whose summary links to one.
- A guide renamed or removed changes `ApiMapTests`' page of the packages it explains.
- The map shows each type's namespace and declaration, and each card names the guide that explains it.

## References

- `tests/NCode.Jose.Site.Tests/Reference/ApiMapTests.cs`, `docs/site/_components/data/api-map.json`,
  `docs/site/reference/api-map.mdx`, `.github/workflows/docs.yml`
- [ADR-1570](1570-every-csharp-sample-in-the-readmes-and-on-the-site-is-a-compiled-test-and-the-api-map-is-generated-from-the-packages.md):
  the generated API map.
- [ADR-1551](1551-the-documentation-site-is-narrative-guides-published-to-github-pages-and-served-at-jose-ncode-io.md):
  the site and its toolchain.
