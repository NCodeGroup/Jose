# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Runs one fuzz target of tests/NCode.Jose.Fuzz under libFuzzer for a fixed time (ADR-1692).
.DESCRIPTION
    Runs on Linux with clang on PATH, such as GitHub's ubuntu-latest runner. It builds the libFuzzer engine for .NET,
    libfuzzer-dotnet, from its source at a pinned commit whose SHA-256 it checks, publishes the harness, writes a fresh
    seed corpus, instruments the packages' assemblies with the sharpfuzz tool .config/dotnet-tools.json pins and fuzzes
    the target for -Seconds. Each input gets 10 seconds, and the harness's managed heap 1 GiB, so a hang or an
    unbounded allocation fails like an unexpected exception. Everything it writes is under artifacts/fuzz. When
    libFuzzer finds an input that fails, the script saves it under artifacts/fuzz/findings/<target> and exits 1; replay
    it with
    dotnet run --project tests/NCode.Jose.Fuzz -- replay <target> <file>.
.PARAMETER Target
    The target to fuzz, one of the names that dotnet run --project tests/NCode.Jose.Fuzz -- list prints.
.PARAMETER Seconds
    How long to fuzz the target, in seconds.
.EXAMPLE
    ./build/Invoke-Fuzz.ps1 -Target jose -Seconds 60
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Target,
    [ValidateRange(1, 86400)]
    [int]$Seconds = 60
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# libfuzzer-dotnet's source at the commit of its release v2025.05.02.0904, and that file's SHA-256 (ADR-1692).
$engineCommit = 'bd39d4e88d715ab460a929943645be2a186cde52'
$engineSha256 = '90F019E2E9AD3A0B93C7ECC2C5AFB2FBFC8B5AAB6AAC51C7E0D349EC79354F36'
# The assemblies whose code the fuzzer instruments: the packages' that read the targets' input, never the key model's
# or the .NET libraries'.
$instrumented = @(
    'NCode.Cose.dll', 'NCode.Cose.Abstractions.dll', 'NCode.Cwt.dll', 'NCode.Cwt.Abstractions.dll', 'NCode.Jose.dll',
    'NCode.Jose.Abstractions.dll', 'NCode.Jose.Discovery.dll', 'NCode.Jose.DPoP.Http.dll', 'NCode.Jose.EdDsa.dll',
    'NCode.Jose.Json.dll', 'NCode.Jose.Secp256k1.dll', 'NCode.Jwk.dll', 'NCode.Jwt.dll', 'NCode.Jwt.Abstractions.dll',
    'NCode.Jwt.AspNetCore.dll', 'NCode.Jwt.SdJwt.dll'
)

if (-not $IsLinux) {
    throw 'libFuzzer runs a .NET target on Linux only: run this script on Linux with clang, such as GitHub''s ubuntu-latest runner.'
}
if (-not (Get-Command clang -ErrorAction SilentlyContinue)) {
    throw 'clang is not on PATH: install it, such as with apt-get install clang, which builds libfuzzer-dotnet.'
}

$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'artifacts/fuzz'
$publish = Join-Path $work 'publish'
$corpus = Join-Path $work 'corpus'
$findings = Join-Path $work "findings/$Target"
$engine = Join-Path $work 'libfuzzer-dotnet'
New-Item -ItemType Directory -Force -Path $work | Out-Null

# The heap limit is the harness's alone: the finally block gives the session back its own value, or removes it.
$heapLimit = $env:DOTNET_GCHeapHardLimit
Push-Location -LiteralPath $root
try {
    if (-not (Test-Path -LiteralPath $engine -PathType Leaf)) {
        $source = Join-Path $work 'libfuzzer-dotnet.cc'
        $uri = "https://raw.githubusercontent.com/Metalnem/libfuzzer-dotnet/$engineCommit/libfuzzer-dotnet.cc"
        # raw.githubusercontent.com can refuse a request with a 5xx, such as 503 Backend.max_conn reached: the download
        # is tried 5 times, 5 seconds apart, and still fails the script when every try fails.
        Invoke-WebRequest -Uri $uri -OutFile $source -MaximumRetryCount 4 -RetryIntervalSec 5
        $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
        if ($hash -ne $engineSha256) {
            Remove-Item -LiteralPath $source
            throw "libfuzzer-dotnet.cc has the SHA-256 $hash, not $engineSha256."
        }
        clang -fsanitize=fuzzer -O2 $source -o $engine
        if ($LASTEXITCODE) { throw "clang exited $LASTEXITCODE building libfuzzer-dotnet." }
    }

    dotnet tool restore
    if ($LASTEXITCODE) { throw "dotnet tool restore exited $LASTEXITCODE." }

    if (Test-Path -LiteralPath $publish) { Remove-Item -LiteralPath $publish -Recurse -Force }
    dotnet publish tests/NCode.Jose.Fuzz/NCode.Jose.Fuzz.csproj --configuration Release --output $publish --nologo
    if ($LASTEXITCODE) { throw "dotnet publish exited $LASTEXITCODE." }
    $harness = Join-Path $publish 'NCode.Jose.Fuzz'

    $targets = @(& $harness list)
    if ($LASTEXITCODE) { throw "The harness exited $LASTEXITCODE listing its targets." }
    if ($Target -cnotin $targets) { throw "No fuzz target '$Target': the targets are $($targets -join ', ')." }

    # The harness writes the seed corpus before its assemblies are instrumented: instrumented code runs only under
    # libFuzzer, and fails with an AccessViolationException outside it.
    if (Test-Path -LiteralPath $corpus) { Remove-Item -LiteralPath $corpus -Recurse -Force }
    & $harness seed $corpus
    if ($LASTEXITCODE) { throw "The harness exited $LASTEXITCODE writing the seed corpus." }
    $seeds = Join-Path $corpus $Target
    if (-not (Get-ChildItem -LiteralPath $seeds -File)) {
        throw "The seed corpus of '$Target' is empty."
    }
    New-Item -ItemType Directory -Force -Path $findings | Out-Null

    foreach ($assembly in $instrumented) {
        dotnet tool run sharpfuzz (Join-Path $publish $assembly)
        if ($LASTEXITCODE) { throw "sharpfuzz exited $LASTEXITCODE instrumenting $assembly." }
    }

    $env:DOTNET_GCHeapHardLimit = '0x40000000'
    & $engine "--target_path=$harness" "--target_arg=$Target" "-max_total_time=$Seconds" '-timeout=10' "-artifact_prefix=$findings/" $seeds
    if ($LASTEXITCODE) {
        Write-Error "libFuzzer found an input that fails the target '$Target': it is under $findings. Replay it with dotnet run --project tests/NCode.Jose.Fuzz -- replay $Target <file>." -ErrorAction Continue
        exit 1
    }
    "Fuzzed '$Target' for $Seconds seconds: no failure."
}
finally {
    $env:DOTNET_GCHeapHardLimit = $heapLimit
    Pop-Location
}
