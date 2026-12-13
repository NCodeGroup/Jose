# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Publishes the native AOT smoke application, tests/NCode.Jose.AotSmoke, runs it and checks its exit code and output
    (ADR-1641).
.DESCRIPTION
    The publish treats every trim and AOT warning as an error, as every build does. It needs the native toolchain: the
    Desktop development with C++ workload of Visual Studio on Windows, clang on Linux. The check passes only when the
    application exits 0 and prints exactly the expected lines; otherwise it prints "AOT smoke: FAILED" and exits 1.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $output = Join-Path (Get-Location) 'artifacts/aot-smoke'
    dotnet publish tests/NCode.Jose.AotSmoke/NCode.Jose.AotSmoke.csproj --configuration Release --output $output --nologo
    if ($LASTEXITCODE) {
        "AOT smoke: FAILED: dotnet publish exited $LASTEXITCODE."
        exit 1
    }
    $name = if ($IsWindows) { 'NCode.Jose.AotSmoke.exe' } else { 'NCode.Jose.AotSmoke' }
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
    $expected = @('jws: ok', 'jwe: ok', 'jwk set: ok', 'AOT smoke: PASSED')
    if (($lines -join "`n") -cne ($expected -join "`n")) {
        "AOT smoke: FAILED: the application printed other lines than $($expected -join ', ')."
        exit 1
    }
    exit 0
}
finally { Pop-Location }
