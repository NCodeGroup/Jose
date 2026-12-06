# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    The project's gate: the build guards check (build/Test-BuildGuards.ps1), then the Definition of Done, build/dod.ps1.
.DESCRIPTION
    build/dod.ps1 is template-owned and has no stage for the project's own checks, so this script runs them before it.
    -Fast and -Filter are passed on to build/dod.ps1.
#>
[CmdletBinding()]
param([switch]$Fast, [string]$Filter)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    # Each guard of Directory.Build.targets and build/NCode.Jose.Boundary.targets passes and refuses the fixture
    # projects it should, so a guard an edit breaks fails here instead of passing every project (ADR-1549, ADR-1559).
    ./build/Test-BuildGuards.ps1
    $dod = @{}
    if ($Fast) { $dod.Fast = $true }
    if ($Filter) { $dod.Filter = $Filter }
    & (Join-Path $PSScriptRoot 'dod.ps1') @dod
    exit $LASTEXITCODE
}
finally { Pop-Location }
