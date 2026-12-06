<!-- template:readme-header -->
<p align="center">
  <img src="NCodeGroup.png" alt="NCode Group" width="96" height="96">
</p>

<h1 align="center">NCode.Jose</h1>

<p align="center">
  JOSE for .NET: JWS signing, JWE encryption, JWT issuance and validation, JWK, SD-JWT, COSE and CWT, over a key model whose private key material stays encrypted in memory.
</p>

<p align="center">
  <a href="https://www.nuget.org/packages/NCode.Jose/"><img alt="NuGet version" src="https://img.shields.io/nuget/v/NCode.Jose?logo=nuget"></a>
  <a href="https://www.nuget.org/packages/NCode.Jose/"><img alt="NuGet downloads" src="https://img.shields.io/nuget/dt/NCode.Jose?logo=nuget"></a>
  <a href="https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/NCodeGroup/Jose/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.nuget.org/packages/NCode.Jose#supportedframeworks-body-tab"><img alt="Target framework" src="https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FJose%2Fmain%2Fsrc%2FNCode.Jose%2FNCode.Jose.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4"></a>
  <a href="https://jose.ncode.io/"><img alt="Documentation" src="https://img.shields.io/badge/docs-jose.ncode.io-512BD4"></a>
  <a href="LICENSE.txt"><img alt="License" src="https://img.shields.io/github/license/NCodeGroup/Jose"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NCodeGroup/Jose"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/NCodeGroup/Jose/badge"></a>
</p>
<!-- /template:readme-header -->

Issues and discussion are welcome, and code is by invitation while the design settles, as [CONTRIBUTING.md](CONTRIBUTING.md) says.

## Installation

Add the package to a project:

```shell
dotnet add package NCode.Jose
```

## Quick start

<!-- The shortest code that uses NCode.Jose: what to register or create, and the first call. -->

## Usage

<!-- The library's main tasks, one ### section each, with a short example. -->

## Development

The quickest way to start is the dev container: open the repository in a GitHub Codespace, or in VS Code with the Dev Containers extension, and [.devcontainer/devcontainer.json](.devcontainer/devcontainer.json) installs PowerShell 7 and the project's tools and packages, so the commands below run as they are. [CONTRIBUTING.md](CONTRIBUTING.md) says what to install without it.

Run from the repository root in PowerShell 7.6 or later:

| Task | Command |
|---|---|
| Build | `dotnet build` |
| Test | `dotnet test` |

## AI-Assisted Workflow

This repository is set up for plan-then-execute coding: Claude Opus plans each change into `PLAN.md`, a cheaper model executes it one verified step at a time, and any step that needs a decision goes back to Opus. [AGENTS.md](AGENTS.md) is the index of the instructions every agent follows.

Work in Claude Code or GitHub Copilot, and switch whenever you like: both have the same commands, and `PLAN.md` is the only state they share, so one can plan and the other execute. Each bills its own subscription.

| Tool | Plan | Execute | Re-plan one step | Review | Land, then finish |
|---|---|---|---|---|---|
| Claude Code | `/plan-feature <what to build>` (or `/plan-bugfix`, `/plan-refactor`, `/plan-tests`, …), or `/plan-issue #42` for an issue, then review `PLAN.md` | `/orchestrate-plan` | `/replan-step N` | `/review-plan-diff` | `/ship-plan`, then `/finish-plan` |
| Copilot Chat in VS Code | The Copilot Planner agent on Opus, or `/plan-feature` or `/plan-issue #42` | Run all steps with subagents, or Execute next step | Re-plan with the planner | Review the work | `/ship-plan`, then `/finish-plan` |
| Copilot CLI | `copilot --model claude-opus-5.5`, then `/plan-feature` or `/plan-issue #42` | `/orchestrate-plan` | `/replan-step N` | `/review-plan-diff` | `/ship-plan`, then `/finish-plan` |

In Claude Code, plan in Accept edits mode and execute in Auto.

Each plan gets its own git worktree under `.claude/worktrees/`, in every tool, so several sessions can work on different plans at once.

The workflow files come from a Copier template, which owns them: never edit `.template/`, `.template-version`, `.githooks/pre-push`, `.github/instructions/project-template.instructions.md`, `.copier-answers.yml`, `CLAUDE.md` or the commands, agents and skills the template generates. To change how agents work here, edit `AGENTS.md` or a file it lists. To pull in template improvements, run `.\.template\Update-Project.ps1`: it updates itself, replaces the template's files, merges template changes into the shared settings files, and never touches `AGENTS.md`, and in this README and the packages' readmes renders again only the blocks between `<!-- template:<name> -->` and `<!-- /template:<name> -->` markers, such as the header and the `## Project` list, from the answers: change them with `.\.template\Update-Project.ps1 -Data`, never by editing inside the markers. To plan the update first, with a trial run, the project files that need changing and the checks, run `/plan-template-update`. The weekly `template-update` workflow opens an issue, labeled `template-update`, when a newer template version is out, and closes it once the project has updated; `/plan-issue` plans it.

## Project

<!-- template:readme-project -->
- [Documentation site](https://jose.ncode.io/): the guides and the API reference.
- [Issues](https://github.com/NCodeGroup/Jose/issues): report a bug or ask for a feature.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to set up, build, test and propose a change.
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md) and [ROADMAP.md](ROADMAP.md): how we work together, who decides, and where the project is going.
- [docs/architecture.md](docs/architecture.md) and [docs/assurance-case.md](docs/assurance-case.md): how the project is built, and why it meets its security requirements.
- [docs/decisions/](docs/decisions/README.md): the decisions behind the design, the project's and the template's.
- [docs/replies.md](docs/replies.md): the replies the maintainers post to people outside the project.
- [CHANGELOG.md](CHANGELOG.md): in the Keep a Changelog format, what the product does until its first stable release, and what changed in each release from then on.
- [LICENSE.txt](LICENSE.txt): the license.
<!-- /template:readme-project -->

## License

NCode.Jose is licensed under the [Apache License 2.0](LICENSE.txt).
