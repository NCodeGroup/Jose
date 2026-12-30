### Changed

- The agent commands, prompt files, Copilot skills, Claude Code commands and template scripts come from project-template v0.252.0: the tag workflow queues every waiting run, the landing check refuses a version another landing pull request names, and `.template/Test-NestedCalls.ps1` names an anonymous object in another call's arguments. ([project-template#1964](https://github.com/NCodeGroup/project-template/issues/1964), [project-template#2016](https://github.com/NCodeGroup/project-template/issues/2016), [project-template#2006](https://github.com/NCodeGroup/project-template/issues/2006))

### Fixed

- Copilot CLI and Claude Code each load every instruction file once, and Copilot CLI starts on its long context window, so a session doesn't stop with "Static system messages and tool definitions exceed the model's usable context budget". ([project-template ADR-0970](https://github.com/NCodeGroup/project-template/blob/v0.252.0/template/docs/decisions/project-template/0970-each-agent-tool-loads-each-instruction-file-once.md), [project-template ADR-0972](https://github.com/NCodeGroup/project-template/blob/v0.252.0/template/docs/decisions/project-template/0972-a-repository-that-names-copilot-clis-model-names-its-context-tier-too.md))
- Claude Code reads the project's own C# conventions, `csharp-production.instructions.md` and `csharp-tests-project.instructions.md`, before it edits a file they cover, through `.claude/rules/`.
