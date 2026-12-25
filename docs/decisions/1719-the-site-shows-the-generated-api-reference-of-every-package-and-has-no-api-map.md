# 1719. The site shows the generated API reference of every package and has no API map

- **Status:** Accepted
- **Date:** 2026-12-25
- **Deciders:** NCode Group
- **Supersedes:** 1591
- **Amends:** 1570

## Context

[ADR-1570](1570-every-csharp-sample-in-the-readmes-and-on-the-site-is-a-compiled-test-and-the-api-map-is-generated-from-the-packages.md)
decision 5 has `ApiMapTests` write `docs/site/_components/data/api-map.json` from the packages' public types, and
[ADR-1591](1591-the-api-map-takes-the-toolchains-schema-and-is-drawn-by-its-apimap-component.md) has the toolchain's
`ApiMap` component draw it on `/reference/api-map/`.

The NCodeGroup/docs toolchain, from v0.37.1 (the version `.github/workflows/docs.yml` pins), generates an API reference
from the projects that `apiReference` in `site.config.json` lists and from their XML documentation: an index of the
packages, a page for each namespace and a page for each type, with the guide a type's `<seealso href="/folder/page/"/>`
names. The toolchain's ADR-1044 says that a site shows its API reference or its API map, never both, and that a site
that turns the reference on deletes the map and the page that draws it in the same change. The toolchain's ADR-1047
decision 5 has a comment name a type of another package in `<c>`, not in `<see cref>`.

## Decision

1. `apiReference` in `docs/site/site.config.json` lists the project of every package under `src/`, and
   `ApiReferenceProjectsTests` fails when the list and `src/` differ.
2. The API map is removed: `api-map.json`, `reference/api-map.mdx` and `ApiMapTests`. This replaces decision 5 of
   ADR-1570 and all of ADR-1591.
3. Each public type's documentation comment ends with `<seealso href="/<folder>/<page>/"/>`, naming the site page that
   explains it, and names a type of another package in `<c>`.
4. The rest of ADR-1570 holds: every C# sample is a compiled test.

## Options considered

- **The reference and the map together.** Rejected: the toolchain refuses the pair, and the map repeats what the
  reference shows.
- **Keep the map and leave the reference off.** Rejected: the map lists types and summaries only, and its entries
  need a test and a hand-run rewrite whenever the public API changes.

## Consequences

- A change to a public type's summary or a new public type needs no map rewrite; the site's build reads them.
- A public type or member without a summary, or a `cref` that names nothing, fails the site's build.
- A new package's project joins `apiReference`, or the new test fails.

## References

- [NCodeGroup/docs README, "The API reference"](https://github.com/NCodeGroup/docs/blob/main/README.md)
- [NCodeGroup/docs ADR-1044](https://github.com/NCodeGroup/docs/blob/main/docs/decisions/1044-a-site-shows-its-api-reference-or-its-api-map-never-both-and-site-new-writes-the-reference-into-a-librarys-site.md)
