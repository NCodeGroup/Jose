# 1570. Every C# sample in the READMEs and on the site is a compiled test, and the API map is generated from the packages

- **Status:** Accepted (amended by 1591 and 1719) (amended by 1591)
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

The documentation site ([ADR-1551](1551-the-documentation-site-is-narrative-guides-published-to-github-pages-and-served-at-jose-ncode-io.md))
and the READMEs show C#, and a sample typed into a page drifts from the API with nothing failing. NCodeGroup/Registration
keeps both kinds as compiled tests
([its ADR-1007](https://github.com/NCodeGroup/Registration/blob/v0.1.1/docs/decisions/1007-every-csharp-sample-in-the-readmes-and-on-the-site-is-a-compiled-test.md)),
as NCode.Disposables and NCode.Buffers do, and records what shapes that: MarkdownSnippets can't write into an `.mdx`
page, whose MDX rejects its HTML comments; a package's own test project can see internal members a reader can't; and
MarkdownSnippets and the site's build read sample keys from every C# file, in one key space, and read some marker lines
differently. `build/dod.ps1` is template-owned and has no stage for any of it
([project-template ADR-0117](project-template/0117-one-definition-of-done-gates-every-change.md)).

Three facts of this repository differ from Registration's. Its nineteen packages ship about 2,400 lines of public API in
their `PublicAPI.Shipped.txt` files and 281 public types, too many for an API map written by hand, entry by entry. Its
packages and tests hold single-word regions, such as `#region Helpers`, which MarkdownSnippets reads as samples. And
`build/NCode.Jose.Boundary.targets` requires every project's namespaces to start with its name without `.Tests`
([ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)).

## Decision

**Every C# sample in the READMEs and on the site's pages is a region of a compiled, passing xUnit test: MarkdownSnippets
copies the READMEs' samples from the tests, and the site's build includes a page's samples by key. The API map lists every
public type, generated from the packages by a test that fails when the map differs. `build/gate.ps1` checks the samples,
then runs the Definition of Done, whose Test stage runs the samples and the API map test.**

1. A README sample is a region of a fact in `ReadmeSamplesTests` in its package's test project:
   `tests/NCode.Jose.Tests` for `src/NCode.Jose/README.md`, `tests/NCode.Jwt.Tests` for `src/NCode.Jwt/README.md` and
   `README.md`'s quick start, and `tests/NCode.Cwt.Tests` for `src/NCode.Cwt/README.md`. `dotnet mdsnippets`
   (MarkdownSnippets.Tool, in `.config/dotnet-tools.json`) writes each `snippet: <Key>` line of the READMEs as its region,
   with the `InPlaceOverwrite` convention and `OmitSnippetLinks` from `mdsnippets.json`.
2. A site sample is a region in `tests/NCode.Jose.Site.Tests`, which no package grants `InternalsVisibleTo`, in the
   namespace `NCode.Jose.Site.<Folder>`, as ADR-1538's namespace rule requires, so it compiles only as a consumer's code
   would. A page's samples are in one file named for the page, in a folder named for its folder:
   `docs/site/guides/sign-and-verify-a-jws.mdx` has `Guides/SignAndVerifyAJwsSamples.cs`. Each sample has a fact named
   `<Key>Sample_Runs`; a sample of type declarations sits beside the class, and its fact uses the types. CSharpier formats
   the project to 90 columns, so a sample fits the page's content column.
3. A page includes a sample with an empty fenced block whose info string is `cs snippet=<Key>`, holds no copy of C# that
   must compile, and may include a README sample by its key. `mdsnippets.json` excludes `*.mdx` and `*.astro`.
4. A key is PascalCase letters and digits, defined once in the repository whatever its letter case; a site sample's key
   starts with `Site`, and no other key does. A region whose name has no space is a problem only when that name is a key,
   in any letter case, since only then would a README take it.
5. The API map on `/reference/api-map/` lists every public type of every package, with its kind, its namespace and the
   summary of its XML documentation. `ApiMapTests` in `tests/NCode.Jose.Site.Tests` computes it from the packages'
   assemblies and their XML documentation files and fails when `docs/site/_components/data/api-map.json` differs; with
   `NCODE_JOSE_UPDATE_API_MAP` set to `1` it writes the file instead. `docs/site/_components/ApiMap.astro` draws it. A
   reference of every member stays the toolchain's change, as ADR-1551 decision 1 says: the map names types, and each
   package's `PublicAPI.Shipped.txt` lists its members.
6. `build/gate.ps1`, which CI and the Landing section's `gate` run, checks the build guards, restores the tools, runs
   `build/Assert-SampleKeys.ps1` (the markers and keys) and `build/Assert-Markdown.ps1` (fails when `dotnet mdsnippets`
   changes a README or a page), each after its offline test, then `build/dod.ps1`. The scripts are NCodeGroup/Registration's
   at its main branch's commit `37b0d2e`, with this repository's names and decision 4's region rule.
7. `tests/NCode.Jose.Site.Tests` names `samples.runsettings`, beside its project file, as its `RunSettingsFilePath`, and
   that file excludes every module from Microsoft.CodeCoverage's collection, so a site sample never counts as coverage of
   a package.
8. `build/site.mjs` is the toolchain's launcher, `fixture/build/site.mjs` of NCodeGroup/docs at the release
   `.github/workflows/docs.yml` pins, copied unchanged, as ADR-1551's consequences name it. It is the toolchain's file,
   copied again to take a change, not Node.js code this repository maintains.

## Options considered

- Samples typed into the READMEs and pages. Rejected: nothing fails when the API changes.
- MarkdownSnippets writing into the pages too. Rejected: MDX rejects its markers.
- Site samples in a package's test project. Rejected: that project could use members a reader can't.
- The checks as stages of `build/dod.ps1`. Rejected: the template owns it, and an update would drop them.
- An API map of every member, written by hand and checked line by line against `PublicAPI.Shipped.txt`, as
  NCodeGroup/Registration's is. Rejected: about 2,400 entries, each with a summary that repeats the XML documentation.
- An API map generated from the source files by a script. Rejected: reading C# declarations and their comments without
  a compiler misreads attributes, nested types and partial types; the assemblies and their XML documentation are what
  ships.
- Renaming every single-word region so that none is a sample to MarkdownSnippets. Rejected: it changes the packages'
  code for a rule that matters only for a region named like a key.
- Site samples counted as coverage of the packages. Rejected: a package line only a sample runs passes the coverage gate
  untested.
- Compiled tests copied into the READMEs and included in the pages by key, a generated map of types, and a project gate
  (chosen).

## Consequences

- A README sample changes in its test, then `dotnet mdsnippets` runs; an edit inside a README's `<!-- snippet: -->` block
  is overwritten.
- A sample that uses an internal member fails the build of `tests/NCode.Jose.Site.Tests`.
- The gate doesn't build the site: a page that names a key no test defines fails `.github/workflows/docs.yml`.
- A change that adds, removes or renames a public type, or changes its summary, fails the API map test until the map
  is rewritten in the same change, with `NCODE_JOSE_UPDATE_API_MAP` set to `1` and
  `dotnet test tests/NCode.Jose.Site.Tests --filter FullyQualifiedName~ApiMapTests -- RunConfiguration.TreatNoTestsAsError=true`,
  which fails when its filter matches no test.
- A package line that only a site sample runs is uncovered in the gate's Coverage stage, so a sample never stands in for a
  unit test.

## References

- `tests/NCode.Jose.Site.Tests/`, the `ReadmeSamplesTests` files, `mdsnippets.json`, `build/gate.ps1`,
  `build/Assert-SampleKeys.ps1`, `build/Assert-Markdown.ps1`, `build/site.mjs`
- [ADR-1551](1551-the-documentation-site-is-narrative-guides-published-to-github-pages-and-served-at-jose-ncode-io.md):
  the site.
- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  the namespaces.
- [#7](https://github.com/NCodeGroup/Jose/issues/7)
