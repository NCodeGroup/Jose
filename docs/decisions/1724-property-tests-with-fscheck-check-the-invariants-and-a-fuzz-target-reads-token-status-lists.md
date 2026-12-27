# 1724. Property tests with FsCheck check the invariants, and a fuzz target reads Token Status Lists

- **Status:** Accepted (amended by 1725)
- **Date:** 2026-12-27
- **Deciders:** NCode Group
- **Amends:** 1692

## Context

[ADR-1692](1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)
fuzzes the parsers of untrusted input with SharpFuzz and libFuzzer, through eight targets, and rejected property tests
with FsCheck because they have no coverage feedback and run in every build. Two gaps remain.

- A Token Status List, which a JWT or CWT validator fetches from a URI the token names and decompresses, has no
  target.
- A fuzz target checks that a parser fails only as documented; it can't check that what a parser accepts is right.
  The invariants of the code that handles keys and time, such as that a signature verifies only for its message and
  key, that a round trip through the serializer returns its payload, or that a NumericDate converts only within the
  range of `DateTimeOffset`, are left to the examples the unit tests pick.

OpenSSF Scorecard's Fuzzing check counts property tests with FsCheck in a .NET project, as project-template ADR-0911
says, and not SharpFuzz targets.

## Decision

**Property tests with FsCheck check the invariants of the parsers and the cryptographic primitives in every build,
beside the libFuzzer targets, and a `status-list` target reads Token Status Lists.**

1. **Property tests.** `tests/NCode.Jose.Tests`, `tests/NCode.Jose.EdDsa.Tests` and `tests/NCode.Jose.Json.Tests`
   reference `FsCheck.Xunit`, the package for the xUnit v2 they run on, and hold `*PropertyTests` classes for the
   Ed25519 and X25519 arithmetic, `DateCoercion`'s NumericDate conversions, the round trip and parsing of
   `IJoseSerializer`, and the compression of `TokenStatusList`. Each property replays a fixed run,
   `[Property(Replay = "<seed>,<odd gamma>")]`, so a build is deterministic, as project-template ADR-0911 asks. This
   supersedes ADR-1692's rejection of property tests: they don't replace the fuzz targets, they check what the targets
   can't. `tests/property-tests.runsettings` keeps FsCheck's and FSharp.Core's modules, which ship their symbols, out
   of those projects' coverage, so the gate's coverage counts only this repository's code.
2. **The `status-list` target.** The targets of ADR-1692 decision 2 gain `status-list`, which reads its input's first
   byte, masked to its low 4 bits, as the bits of a status and the rest as a zlib stream, through
   `TokenStatusList.Decompress` under its default limit, and reads the list's first and last status. Its seeds are a
   64-status list for each supported number of bits. `NCode.Jose.Abstractions`, which holds `TokenStatusList`, is
   among the assemblies `build/Invoke-Fuzz.ps1` already instruments.
3. **A finding.** ADR-1692 decision 3 holds: `status-list` ignores a `StatusListException`, the failure
   `TokenStatusList.Decompress` documents. Its first finding, an `IOException` that a zlib header asking for a preset
   dictionary (RFC 1950 FDICT) let escape, is fixed with a regression test in the change that adds the target, so
   `KnownFindings` names none.

## Options considered

- **More libFuzzer targets alone.** Rejected: a target can't check that an accepted input is right, and Scorecard
  doesn't count it.
- **Property tests in place of the fuzz targets.** Rejected: ADR-1692's reason holds, they have no coverage feedback.
- **Property tests run with a new seed in each build.** Rejected: a failure that a later build doesn't repeat can't be
  reproduced from its log, and project-template ADR-0911 asks for a fixed run.
- **Property tests and a `status-list` target (chosen).**

## Consequences

- Every build runs the property tests.
- The daily fuzz run takes one more job.
- A new parser of untrusted input adds a target, as ADR-1692 says, and a new invariant of a parser or primitive adds a
  property.
- Smell: a property without a fixed `Replay`, or a property test file that uses no `FsCheck` type.

## References

- [tests/NCode.Jose.Fuzz](../../tests/NCode.Jose.Fuzz/README.md)
- [FsCheck](https://fscheck.github.io/FsCheck/)
- [project-template ADR-0911](project-template/0911-property-tests-use-the-fscheck-package-for-the-projects-xunit-version.md):
  property tests use the FsCheck package for the project's xUnit version
- [#561](https://github.com/NCodeGroup/Jose/issues/561) (this decision)
