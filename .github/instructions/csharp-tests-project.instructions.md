---
description: NCode.Jose's own C# conventions for test code, beside the project template's
applyTo: "tests/**/*.cs"
---

# NCode.Jose C# Test Conventions

NCode.Jose's own rules for its test code, the `.cs` files under `tests/`. The project template's [`csharp-tests.instructions.md`](csharp-tests.instructions.md) holds the general test conventions; this file holds what NCode.Jose adds to them, and where the two differ, this file wins.

## Nested Calls

- A test may nest a call in another call's arguments: the named-local rule of [`csharp.instructions.md`](csharp.instructions.md) binds production code only, and `.editorconfig` turns the analyzer rule `NCJ0006` off for `tests/**/*.cs`. A review of a test raises no finding for a nested call.
