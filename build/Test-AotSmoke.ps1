# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Publishes the native AOT smoke application, tests/NCode.Jose.AotSmoke, runs it and checks its exit code and output
    (ADR-1647).
.DESCRIPTION
    The publish treats every trim and AOT warning as an error, as every build does. It needs the native toolchain: the
    Desktop development with C++ workload of Visual Studio on Windows, clang on Linux. The check passes only when the
    application exits 0 and prints exactly the expected lines; otherwise it prints "AOT smoke: FAILED" and exits 1. CI
    runs it after the gate; build/Test-AotSmokeExit.ps1, which build/gate.ps1 runs, tests it offline.
.PARAMETER Root
    The repository to publish from; the default is the repository this script is in.
.PARAMETER Publish
    The command that publishes the application into the folder it is given, run in -Root; the default runs dotnet
    publish. The offline test passes a fake.
.PARAMETER Name
    The file name of the published application; the default is the native executable's. The offline test passes a
    script's.
#>
[CmdletBinding()]
param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [scriptblock]$Publish = {
        param($Output)
        dotnet publish tests/NCode.Jose.AotSmoke/NCode.Jose.AotSmoke.csproj --configuration Release --output $Output --nologo
    },
    [string]$Name = $(if ($IsWindows) { 'NCode.Jose.AotSmoke.exe' } else { 'NCode.Jose.AotSmoke' })
)
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $Root
try {
    $output = Join-Path (Get-Location) 'artifacts/aot-smoke'
    $global:LASTEXITCODE = 0
    & $Publish $output
    if ($LASTEXITCODE) {
        "AOT smoke: FAILED: dotnet publish exited $LASTEXITCODE."
        exit 1
    }
    $application = Join-Path $output $name
    if (-not (Test-Path -LiteralPath $application -PathType Leaf)) {
        "AOT smoke: FAILED: the publish wrote no $name."
        exit 1
    }
    $lines = @(& $application 2>&1 | ForEach-Object { "$_" })
    $exitCode = $LASTEXITCODE
    $lines
    if ($exitCode -ne 0) {
        "AOT smoke: FAILED: the application exited $exitCode."
        exit 1
    }
    $expected = @('jws: ok', 'jwe: ok', 'jwk set: ok', 'jwt: ok', 'jwt profiles: ok', 'sd-jwt: ok', 'sd-jwt vc: ok', 'cose: ok', 'cwt: ok', 'status lists: ok', 'AOT smoke: PASSED')
    if (($lines -join "`n") -cne ($expected -join "`n")) {
        "AOT smoke: FAILED: the application printed other lines than $($expected -join ', ')."
        exit 1
    }
    exit 0
}
finally { Pop-Location }
