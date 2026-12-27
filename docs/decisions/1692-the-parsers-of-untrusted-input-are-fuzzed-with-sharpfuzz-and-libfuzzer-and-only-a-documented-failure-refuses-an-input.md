# 1692. The parsers of untrusted input are fuzzed with SharpFuzz and libFuzzer, and only a documented failure refuses an input

- **Status:** Accepted (amended by 1724)
- **Date:** 2026-12-15
- **Deciders:** NCode Group

## Context

NCode.Jose reads input its caller doesn't control: JWS and JWE in the compact and JSON serializations, JWT claim sets,
JWKs and JWK Sets, SD-JWTs with their disclosures and presentations, CBOR maps, COSE messages and keys, CWTs and DPoP
proofs. Each documents how it refuses an input
([ADR-1690](1690-the-public-api-names-each-concept-one-way-and-its-types-signatures-and-failures-follow-one-set-of-rules.md)
decision 8), and the tests check the inputs someone thought of. These forces shape how the rest are found:

- **.NET has a coverage-guided fuzzer.** SharpFuzz instruments .NET assemblies and runs a target under libFuzzer
  through libfuzzer-dotnet on Linux, as NCode.Secrets fuzzes its key imports (its ADR-1667). Instrumented code runs
  only under libFuzzer: outside it, it fails with an `AccessViolationException`.
- **The hosted fuzzing services don't take .NET.** ClusterFuzzLite supports C, C++, JVM languages, Go, Python, Rust
  and Swift (its documentation, read 2026-12-15).
- **A signature stops a mutated message early.** A JWT's or a CWT's claims are read only after the signature or MAC
  verifies, which a mutated token never passes.
- **A finding can be a vulnerability.** [SECURITY.md](../../SECURITY.md) sends one to a private security advisory,
  while a public repository's workflow runs and artifacts are public.

## Decision

**Each parser of untrusted input is a SharpFuzz target that libFuzzer runs for a fixed time, each day and on a pull
request that changes the harness; an input fails its target when the parser throws anything but its documented failure
or the exception of a known finding that target showed, runs more than 10 seconds or allocates more than 1 GiB.**

1. **The harness.** `tests/NCode.Jose.Fuzz`, a console project nothing packs, runs, replays, seeds and lists the
   targets, and `.config/dotnet-tools.json` pins the `sharpfuzz` tool at its SharpFuzz version. Its target table holds
   methods alone, so nothing instrumented runs before libFuzzer starts. A target is synchronous, so `FuzzServices.Wait`
   blocks on a task, the one exception to the ban on blocking in `build/BannedSymbols.txt` (RS0030): the harness runs on
   no synchronization context, and its operations reach no network.
2. **The targets.** `jose`, `jwt`, `jwk`, `sd-jwt`, `cbor`, `cose`, `cwt` and `dpop`, one per parser group. `jwt` and
   `cwt` sign or authenticate their input with the harness's key, so the claims reader is reached.
3. **A finding.** Each target ignores its parser's documented failure: a `JoseException` for `jose`, a
   `CoseException` for `cbor` and `cose`, an `SdJwtException` for the SD-JWT holder, an `ArgumentException` of that
   exact type or a `NotSupportedException` for `jwk`, and nothing for a check that returns a result. `KnownFindings`
   names the exception of each finding that an issue tracks with the targets whose runs showed it, which only those
   targets ignore until its fix deletes it, so a scheduled run stays green and the same exception in another target
   still fails it. `DOTNET_GCHeapHardLimit` turns an allocation past 1 GiB into an `OutOfMemoryException`.
4. **The seeds.** The harness writes them each run: inputs it encodes with the packages, with keys derived from fixed
   labels so they verify in the next process, and the published examples the COSE and SD-JWT tests hold, embedded as
   text. No seed file is committed.
5. **The runs.** `build/Invoke-Fuzz.ps1` builds libfuzzer-dotnet from a pinned commit whose SHA-256 it checks,
   publishes the harness, writes the seeds, instruments the packages' assemblies and fuzzes one target.
   `.github/workflows/fuzz.yml` runs every target on `ubuntu-latest` for 300 seconds each day and for 60 seconds on a
   pull request that changes the harness or what it runs with, and keeps a failing input for 14 days.
6. **A finding's path.** A finding is reduced with libFuzzer's `-minimize_crash`, reported as an issue, or privately as
   a security advisory when it is a vulnerability, named in `KnownFindings` with the targets that showed it while its
   issue is open, and fixed with a regression test that reads the reduced input.

## Options considered

- **Property tests with FsCheck.** Rejected: no coverage feedback, and they run in every build.
- **ClusterFuzzLite.** Rejected: it doesn't run a .NET target.
- **Committed seed files.** Rejected: they drift from the formats the packages write.
- **A scheduled run that fails until each finding is fixed.** Rejected: a failed run on the default branch holds every
  agent's landing ([project-template ADR-0067](project-template/0067-a-failed-run-on-a-merge-commit-stops-the-line.md)).
- **SharpFuzz and libFuzzer in a scheduled workflow (chosen).**

## Consequences

- Each target runs with one command on Linux, and elsewhere in the Linux image `AGENTS.md` names.
- A new finding on the default branch holds an agent's landing until it is named in `KnownFindings` or fixed.
- A new parser of untrusted input adds a target, its seeds and its row in the workflow's matrix.
- Smell: a target that ignores an exception its parser doesn't document outside `KnownFindings`, a known finding
  scoped to a target that never showed it, or a committed seed.

## References

- [tests/NCode.Jose.Fuzz](../../tests/NCode.Jose.Fuzz/README.md), [build/Invoke-Fuzz.ps1](../../build/Invoke-Fuzz.ps1)
  and [fuzz.yml](../../.github/workflows/fuzz.yml)
- [SharpFuzz](https://github.com/Metalnem/sharpfuzz), [libfuzzer-dotnet](https://github.com/Metalnem/libfuzzer-dotnet)
  and [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/)
- [#192](https://github.com/NCodeGroup/Jose/issues/192) (this decision)
