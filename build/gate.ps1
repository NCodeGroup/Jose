# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    The project's gate: the offline test of the prelude build/env.ps1 (build/Test-Env.ps1), the build guards check
    (build/Test-BuildGuards.ps1, whose exit code on a failed case build/Test-BuildGuardsExit.ps1 tests offline), the
    sample key check (build/Assert-SampleKeys.ps1, tested offline by build/Test-AssertSampleKeys.ps1), the README
    samples check (build/Assert-Markdown.ps1, tested offline by build/Test-AssertMarkdown.ps1) and the offline test of
    the native AOT smoke check, build/Test-AotSmoke.ps1, which CI runs (build/Test-AotSmokeExit.ps1), then the
    Definition of Done, build/dod.ps1, whose Test stage runs the site's samples and the API map test (ADR-1570).
.DESCRIPTION
    build/dod.ps1 is template-owned and has no stage for the project's own checks, so this script runs them before it.
    -Fast and -Filter are passed on to build/dod.ps1.
#>
[CmdletBinding()]
param([switch]$Fast, [string]$Filter)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    # build/env.ps1, the prelude of the Landing section of AGENTS.md, runs before the gate on a workstation and never
    # in CI, so its offline test runs here, where a broken prelude fails CI too.
    ./build/Test-Env.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    # Each guard of Directory.Build.targets and build/NCode.Jose.Boundary.targets passes and refuses the fixture
    # projects it should, so a guard an edit breaks fails here instead of passing every project (ADR-1549, ADR-1559).
    # The check's exit code on a failed case is tested offline first, so a check that stops reporting a failed case by
    # its exit code fails here instead of passing every guard.
    ./build/Test-BuildGuardsExit.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    ./build/Test-BuildGuards.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    dotnet tool restore
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    # The READMEs and the site's pages take their samples by key from every C# file, so every marker has the one form
    # both tools read alike, a key is PascalCase and defined once, and only a site sample's key, in
    # tests/NCode.Jose.Site.Tests, starts with Site (ADR-1570). The check's rules are tested offline first, so a rule
    # broken in the check fails here instead of passing every key.
    ./build/Test-AssertSampleKeys.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    ./build/Assert-SampleKeys.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    # The READMEs' C# samples are copied from the tests, and MarkdownSnippets must leave the site's pages alone
    # (ADR-1570): build/Assert-Markdown.ps1 fails on a README or page dotnet mdsnippets changes. Its rules are tested
    # offline first, so a rule broken in the check fails here instead of passing every README.
    ./build/Test-AssertMarkdown.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    ./build/Assert-Markdown.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    # CI runs the native AOT smoke check, build/Test-AotSmoke.ps1, after the gate, on a runner with the native
    # toolchain (ADR-1647). Its exits are tested offline here, against a fake publish and application, so a check an
    # edit breaks fails here instead of passing or blocking every pull request.
    ./build/Test-AotSmokeExit.ps1
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    $dod = @{}
    if ($Fast) { $dod.Fast = $true }
    if ($Filter) { $dod.Filter = $Filter }
    & (Join-Path $PSScriptRoot 'dod.ps1') @dod
    exit $LASTEXITCODE
}
finally { Pop-Location }
