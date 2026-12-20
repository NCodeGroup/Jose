# 1548. The product's code arrives as a copy of NCodeGroup/identity at a release tag, and its history stays there

- **Status:** Accepted
- **Date:** 2026-12-05
- **Deciders:** NCode Group

## Context

At the `v0.7.4` tag of NCodeGroup/identity the product is 19 projects under `src/`, 15 test projects under `tests/` and
`benchmarks/NCode.Jose.EdDsa.Benchmarks`. `git log v0.7.4` lists 7 commits under those folders, each subject citing an
NCodeGroup/identity issue or pull request as `#N`, and their older history is under the `NCode.Identity.*` folders they
had (read 2026-12-05).

Both repositories are Apache-2.0, and their C# files open with `// Copyright © NCode Group` and
`// SPDX-License-Identifier: Apache-2.0` (read 2026-12-05). The code cites NCodeGroup/identity's records by bare number.
[NCodeGroup/identity ADR-1546](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1546-a-record-that-decides-only-ncode-joses-code-moves-with-it-and-keeps-its-number.md)
moves the records that decide only the product, with their numbers.

## Decision

**The product's code, tests and benchmark arrive as one copy of their folders at an NCodeGroup/identity release tag, and
their history before it stays in NCodeGroup/identity.**

1. **One copy at a tag.** The copy is of the newest NCodeGroup/identity release tag when the story is planned, `v0.7.4`
   or later; its commit message and pull request name the tag and the commit it points to.
2. **What is copied.** The nineteen packages' projects with their readmes and public API files, their test projects and
   the benchmark; build files only as this repository's record of the product's build rules decides.
3. **What the copy changes.** Only citations of NCodeGroup/identity's records (to this repository's record that holds
   the decision, else `NCodeGroup/identity ADR-NNNN` linked at the tag), repository URLs, and the
   `NCode.Identity.Registration` reference, which becomes the `NCode.Registration` package
   ([NCodeGroup/identity ADR-1541](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1541-the-registration-builder-is-ncode-registration-a-standalone-package-in-a-repository-of-its-own.md)).
4. **History.** The history before the copy is read in NCodeGroup/identity at the cited tag, with `git log --follow`.
5. **Records.** The records NCodeGroup/identity ADR-1546 decision 1 moves arrive the same way and keep their numbers,
   all 1540 or below; this repository's own records take numbers from 1547
   ([ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md)),
   above every NCodeGroup/identity record on the product's move (1538 to 1546), so a bare citation the copy misses names
   no other record here.

## Options considered

- **History carried with `git filter-repo` and merged.** Rejected: every commit is rewritten, its signature lost and
  each `#N` links this repository's issues; the paths before the folders' names change must be named too; and the merge
  lands commits no pull request here reviewed.
- **A submodule or subtree of NCodeGroup/identity.** Rejected: the code would not live here.
- **Moved records renumbered.** Rejected: NCodeGroup/identity ADR-1546 keeps their numbers.
- **A copy at a tag (chosen).**

## Consequences

- `git blame` here starts at the copy, and the history before it stays public and tagged in NCodeGroup/identity.
- Review compares the copy with the tag, so a reviewer reads only what item 3 lists as changed.
- A bare citation in the copy names the record NCodeGroup/identity moved under that number, or no record here.
- Smell: a copied file that differs from the tag beyond item 3.

## References

- [ADR-1538](1538-the-jose-stack-is-the-ncode-jose-product-and-its-packages-are-named-for-the-specifications-they-implement.md):
  The JOSE stack is the NCode.Jose product, and its packages are named for the specifications they implement
  — the product and its package names
- [NCodeGroup/identity ADR-1541](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1541-the-registration-builder-is-ncode-registration-a-standalone-package-in-a-repository-of-its-own.md)
  — the registration package
- [NCodeGroup/identity ADR-1546](https://github.com/NCodeGroup/identity/blob/v0.7.4/docs/decisions/1546-a-record-that-decides-only-ncode-joses-code-moves-with-it-and-keeps-its-number.md)
  — the records that move, and their numbers
- [ADR-1547](1547-ncode-joses-versions-start-at-0-1-0-above-every-version-nuget-org-lists-for-its-packages.md) — the
  first number of this repository's own records
- [#4](https://github.com/NCodeGroup/Jose/issues/4) (this decision)
