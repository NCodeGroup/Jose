# NCode.Jose.Fuzz

The fuzz harness of the parsers that read untrusted input
([ADR-1692](../../docs/decisions/1692-the-parsers-of-untrusted-input-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md)).
Each target feeds libFuzzer's inputs to one parser and lets through only an exception that the parser's documentation
doesn't name, so an input that throws another exception, hangs or allocates without bound fails the run. Nothing packs
it, and no test runs it: [fuzz.yml](../../.github/workflows/fuzz.yml) runs every target each day.

## Targets

| Target | What it reads |
| --- | --- |
| `jose` | A JWS or JWE in the compact or JSON serialization, through `IJoseSerializer.Parse` and `DecodeAsync` |
| `jose-asym` | The same, decoded with a P-256, an Ed25519 and an X25519 key, so `ES256`, `EdDSA` and `ECDH-ES` read it |
| `jwe-zip` | The compressed payload of a JWE the harness encrypts under `"zip":"DEF"`, through `DecodeAsync` |
| `jwt` | A JWT claim set, signed by the harness and validated by `IJwtValidator`, then read as a claims identity |
| `jwk` | A JWK and a JWK Set, through `JsonWebKey.Parse`, `JsonWebKeySet.Parse` and each key's projection |
| `sd-jwt` | An SD-JWT or a presentation, through `ISdJwtHolder` and `ISdJwtVerifier` |
| `cbor` | A CBOR map, through `ICoseSerializer.DecodeMap` |
| `cose` | A COSE message, inspected, verified and decrypted, and a COSE_Key or COSE_KeySet, read as public keys and as a symmetric key |
| `cwt` | A CWT claims set, authenticated by the harness as a `COSE_Mac0` and validated by `ICwtValidator` |
| `dpop` | A DPoP proof, through `IDPoPProofService.ValidateProof` |
| `dpop-http` | A response's `WWW-Authenticate` and `DPoP-Nonce` headers and JSON error body, through `UseNonceChallenge` |
| `status-list` | A Token Status List, its first byte the bits of a status and the rest its zlib stream, through `TokenStatusList.Decompress` |
| `provider-metadata` | A provider metadata document, its first byte choosing OpenID Connect or JWT VC Issuer Metadata, through the discovery metadata reader |
| `bearer-token` | The values of an `Authorization` header, one per line, through the token reader of the `Bearer` and `DPoP` schemes |

`KnownFindings.cs` names the exceptions of the findings that issues of their own track, each with the targets whose
runs showed it: only those targets let it pass, until the fix deletes it there.

## Run a target

On Linux with clang and the .NET SDK that `global.json` pins, from the repository root:

```shell
pwsh ./build/Invoke-Fuzz.ps1 -Target jose -Seconds 60
```

On Windows or macOS, run it in the Linux image `AGENTS.md` names, on a fresh clone of your branch, since a git
worktree's `.git` file names a path the container can't read:

```shell
docker run --rm -v "<clone>:/src" -w /src mcr.microsoft.com/dotnet/sdk:10.0-resolute bash -c "apt-get update && apt-get install -y clang && git config --global --add safe.directory /src && pwsh ./build/Invoke-Fuzz.ps1 -Target jose -Seconds 60"
```

Everything the script writes is under `artifacts/fuzz`. On any platform, `dotnet run --project tests/NCode.Jose.Fuzz
-- replay <target> <file or folder>` runs a target on saved inputs without libFuzzer, `seed <folder>` writes the seed
corpus and `list` prints the targets.

## When a target fails

1. Take the input from the run's `fuzz-findings-<target>` artifact or from `artifacts/fuzz/findings/<target>`.
2. Reduce it where the script ran:
   `artifacts/fuzz/libfuzzer-dotnet --target_path=artifacts/fuzz/publish/NCode.Jose.Fuzz --target_arg=<target> -minimize_crash=1 -runs=100000 <input>`.
3. When the failure is a vulnerability, such as a hang or an allocation an attacker controls, report it privately as
   [SECURITY.md](../../SECURITY.md) says, and delete the run's artifact. Otherwise open an issue with the reduced
   input, and name its exception in `KnownFindings.cs` with the issue and the targets that showed it, so the scheduled
   run stays green.
4. The fix adds a regression test that reads the reduced input and expects the documented failure, and deletes the
   finding from `KnownFindings.cs`.

The script tries its download of libfuzzer-dotnet's source five times, five seconds apart, so a job fails there only
when all five tries fail, such as with `503 Backend.max_conn reached` from raw.githubusercontent.com. Such a job is
no finding: run it again.
