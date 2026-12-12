# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Tests that build/Test-BuildGuards.ps1 reports a failed case by its exit code, offline.
.DESCRIPTION
    Copies the check into a temporary folder beside a Directory.Build.targets that holds no target, so its first case
    fails, and runs the copy in this session, as build/gate.ps1 runs the check. Checks that the copy exits 1, prints a
    FAILED line for the case and removes its fixture folder. Exits 1 on the first failed check. build/gate.ps1 runs it
    before the check, whose own run there passes every case.
#>
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) "build-guards-exit-test-$([guid]::NewGuid().ToString('N'))"
$build = Join-Path $root 'build'
New-Item -ItemType Directory -Path $build | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Test-BuildGuards.ps1'), (Join-Path $PSScriptRoot 'NCode.Jose.Boundary.targets') -Destination $build
    Set-Content -LiteralPath (Join-Path $root 'Directory.Build.targets') -Value "<Project />`n" -NoNewline -Encoding utf8NoBOM
    # The check prints with Write-Host, which 6>&1 captures. A throw that escapes the check fails this test with a
    # message, as a wrong exit code does.
    try { $output = & (Join-Path $build 'Test-BuildGuards.ps1') 6>&1 | Out-String }
    catch { Write-Host "FAILED: a failed case threw instead of exiting 1: $_"; exit 1 }
    $code = $LASTEXITCODE
    if ($code -ne 1) { Write-Host "FAILED: a failed case exited $code instead of 1. Output: $output"; exit 1 }
    Write-Host 'ok: a failed case exits 1'
    if ($output -cnotmatch "(?m)^FAILED: Test '") { Write-Host "FAILED: a failed case printed no FAILED line. Output: $output"; exit 1 }
    Write-Host 'ok: a failed case prints FAILED'
    $left = @(Get-ChildItem -LiteralPath (Join-Path $root 'artifacts') -Force -ErrorAction SilentlyContinue)
    if ($left) { Write-Host "FAILED: a failed case left $($left.Count) fixture folders under artifacts/"; exit 1 }
    Write-Host 'ok: a failed case removes its fixture folder'
}
finally { Remove-Item -LiteralPath $root -Recurse -Force }
# Every check passed. The copied check exited 1 and left that code in $LASTEXITCODE, which build/gate.ps1 reads after
# this script returns, so exit 0 sets it to 0.
exit 0
