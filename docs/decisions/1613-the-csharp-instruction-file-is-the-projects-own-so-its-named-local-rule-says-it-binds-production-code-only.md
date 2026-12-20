# 1613. The C# instruction file is the project's own, so its named-local rule says it binds production code only

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

`.github/instructions/csharp.instructions.md` holds the project template's C# conventions for every `.cs` file, and
Claude Code and GitHub Copilot read it before they edit one. The template owns the file: a template update replaces it
and discards a local edit, as `.github/instructions/project-template.instructions.md` says. One of its bullets says not
to nest a call inside another call's arguments and to hoist it into a named local first.

[ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md)
decision 2 keeps the analyzer rule `NCJ0006`, which enforces that bullet, and `.editorconfig` turns it off for
`tests/**/*.cs` and `benchmarks/**/*.cs`: the rule binds production code only. `AGENTS.md` says so, but the bullet
names no scope, so a review that reads the instruction file asks a test to hoist its calls.

`.template/Update-Project.ps1` takes a `project_owned_files` answer, which `.copier-answers.yml` records, that makes a
template-owned file the project's: an update leaves the file as the project has it and prints the template's change to
it, rendered with the project's answers, for the update's plan to take in by hand. The template's newest release,
v0.208.1, read 2026-12-12, words the bullet as this repository's copy does, with no scope.

## Decision

**The `project_owned_files` answer names `.github/instructions/csharp.instructions.md`, and the file's named-local
bullet says that the rule binds production code only, while tests and benchmarks may nest a call in another call's
arguments.**

1. **Ownership.** A run of `.template/Update-Project.ps1` at the project's template version, with `-NoCommit` and
   `-Data @{ project_owned_files = '.github/instructions/csharp.instructions.md' }`, sets the answer and changes no
   other file. A later run that sets the answer names this file with the others, since the value it gives replaces the
   whole list.
2. **Template changes.** The plan of each template update that changes the file takes the template's change into it by
   hand, from the update's output, keeping the named-local bullet's scope.
3. **Scope.** The bullet names `NCJ0006` and the two globs `.editorconfig` turns it off for, and cites ADR-1549
   decision 2.

## Options considered

- **Edit the template-owned file in place.** Rejected: the next template update discards the edit and lists it as a
  local edit it discarded.
- **State the scope only in `AGENTS.md` or in a project instruction file for tests.** Rejected: the instruction file a
  review reads for every `.cs` file still states the rule with no scope.
- **Ask the template to scope the rule.** Not enough alone: the template's rule binds every project's tests, and the
  scope of `NCJ0006` is this project's choice. The follow-up
  [NCodeGroup/project-template#1266](https://github.com/NCodeGroup/project-template/issues/1266) asks for a way to
  scope one rule without owning the file.
- **Own the file through `project_owned_files` and scope the bullet (chosen).**

## Consequences

- The scope survives every template update, and a review of a test or a benchmark that reads the file raises no
  finding for a nested call.
- A template update that changes the file needs a step that takes the change in by hand; until one does, the project's
  copy lacks it.
- Smell: a template update's plan whose trial prints a template change to this file and that has neither a step taking
  it in nor a decision declining it.

## References

- [ADR-1549](1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md):
  The product carries NCodeGroup/identity's banned-API lists, four analyzer rules and allowed-package check as copies of
  its own
  — the analyzer rule `NCJ0006` and its scope
- `.editorconfig`, `.copier-answers.yml`, `.template/Update-Project.ps1`
- [#115](https://github.com/NCodeGroup/Jose/issues/115) (this decision)
