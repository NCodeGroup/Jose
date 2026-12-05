# 1551. The documentation site is narrative guides, published to GitHub Pages and served at jose.ncode.io

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

NCodeGroup/NCode.Disposables decides its library's documentation site in three records: the site is hand-written
guides built by the shared toolchain in [NCodeGroup/docs](https://github.com/NCodeGroup/docs), with the content in
`docs/site/` and no `package.json` or lockfile in the library's repository
([NCodeGroup/NCode.Disposables ADR-1009](https://github.com/NCodeGroup/NCode.Disposables/blob/v9.1.0/docs/decisions/1009-the-documentation-site-is-narrative-guides-built-by-a-shared-toolchain-outside-this-repository.md));
the site is published to GitHub Pages from the default branch
([NCodeGroup/NCode.Disposables ADR-1012](https://github.com/NCodeGroup/NCode.Disposables/blob/v9.1.0/docs/decisions/1012-the-documentation-site-is-published-to-github-pages-from-the-default-branch.md));
and it is served at a subdomain of `ncode.io`, the domain NCode Group gives to documentation
([NCodeGroup/NCode.Disposables ADR-1013](https://github.com/NCodeGroup/NCode.Disposables/blob/v9.1.0/docs/decisions/1013-the-documentation-site-is-served-at-disposables-ncode-io.md)).
NCode.Buffers is served at `buffers.ncode.io` the same way.

A repository has one GitHub Pages site. `build/ProjectTemplate.props` sets each package's project page from `site.url`
in `docs/site/site.config.json`
([project-template ADR-0152](project-template/0152-a-packages-project-page-is-its-documentation-site.md)).

[NCodeGroup/identity ADR-1538](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
decision 1 names the product NCode.Jose, for JOSE, its base layer.

## Decision

**The product has one documentation site of narrative guides, built by the NCodeGroup/docs toolchain from docs/site/,
published to GitHub Pages from the default branch and served at https://jose.ncode.io/.**

1. **Guides, built elsewhere.** As NCodeGroup/NCode.Disposables ADR-1009 decides for that library: hand-written pages in
   `docs/site/`, with `site.config.json` and the site's own components; no `package.json`, lockfile, Node.js code or
   Astro configuration here; a generated API reference, if wanted, is a change to the toolchain.
2. **Published from the default branch.** `.github/workflows/docs.yml` calls the toolchain's reusable workflow at a
   pinned commit, building on every pull request and deploying on every push to `main`, as NCodeGroup/NCode.Disposables
   ADR-1012 decides.
3. **One site for all nineteen packages**, so each package's project page is the site.
4. **`jose.ncode.io`.** A CNAME record to `ncodegroup.github.io`, DNS only; the repository's Pages settings name the
   domain with HTTPS enforced; `site.url` is `https://jose.ncode.io`; the repository holds no `CNAME` file, as
   NCodeGroup/NCode.Disposables ADR-1013 decides.

## Options considered

- **A subdomain per specification, such as `jwt.ncode.io`.** Rejected: a repository has one Pages site, and the
  packages are one product.
- **`https://ncodegroup.github.io/Jose/`.** Rejected: NCode Group's documentation lives under `ncode.io`.
- **A path under `ncode.io`.** Rejected for NCodeGroup/NCode.Disposables ADR-1013's reasons.
- **The toolchain in this repository.** Rejected for NCodeGroup/NCode.Disposables ADR-1009's reasons: its lockfile's
  packages would join this repository's SBOM and Scorecard result.
- **`jose.ncode.io`, built by the shared toolchain (chosen).**

## Consequences

- The story that builds the site adds `docs/site/`, `docs.yml` and its launcher.
- Maintainers set the Pages source to GitHub Actions, limit the `github-pages` environment to `main`, add the DNS record
  and name the custom domain.
- Every package's nuget.org page links the site from the release after `site.url` is set.

## References

- [NCodeGroup/NCode.Disposables ADR-1009](https://github.com/NCodeGroup/NCode.Disposables/blob/v9.1.0/docs/decisions/1009-the-documentation-site-is-narrative-guides-built-by-a-shared-toolchain-outside-this-repository.md)
  — guides built by a shared toolchain
- [NCodeGroup/NCode.Disposables ADR-1012](https://github.com/NCodeGroup/NCode.Disposables/blob/v9.1.0/docs/decisions/1012-the-documentation-site-is-published-to-github-pages-from-the-default-branch.md)
  — published from the default branch
- [NCodeGroup/NCode.Disposables ADR-1013](https://github.com/NCodeGroup/NCode.Disposables/blob/v9.1.0/docs/decisions/1013-the-documentation-site-is-served-at-disposables-ncode-io.md)
  — served at a subdomain of `ncode.io`
- [NCodeGroup/docs](https://github.com/NCodeGroup/docs) — the shared toolchain
- [NCodeGroup/identity ADR-1538](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md)
  — the NCode.Jose product
- [project-template ADR-0152](project-template/0152-a-packages-project-page-is-its-documentation-site.md) — a
  package's project page is its documentation site
- [#4](https://github.com/NCodeGroup/Jose/issues/4) (this decision)
