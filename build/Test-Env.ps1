# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Tests build/env.ps1 against fake dotnet commands, offline.
.DESCRIPTION
    Each case writes fake dotnet commands, dotnet.ps1 files that PowerShell finds on PATH and that pass dotnet --version
    only in a folder with a global.json. It dot-sources the script in a child pwsh, from another folder, with PATH
    holding only the fake system folder unless the case gives another, and with a fake installer that records the folder
    it installs into, puts that folder on PATH as build/Install-Dotnet.ps1 does and writes a dotnet.ps1 there. It checks
    the exit code and what the child prints: the installs, DOTNET_ROOT, PATH, the caller's error preference and which
    dotnet then runs. A dotnet on PATH that passes installs nothing and changes nothing; an SDK in the user's folder
    goes on PATH without an install, once and first, even when PATH already holds that folder with a trailing separator,
    and an entry that only starts with the folder's name stays; no passing dotnet, or none at all, installs once; a
    second run adds nothing; and an install that leaves no passing dotnet throws, with dotnet's exit code and what it
    printed. Exits 1 on the first failed check. build/gate.ps1 runs it.
#>
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'env.ps1'
$fail = "'A compatible .NET SDK was not found.'; exit 145"
# A fake dotnet that prints $Name for dotnet --version in a folder with a global.json, and fails as dotnet does
# anywhere else.
function Pass([string]$Name) {
    "if (`$args[0] -eq '--version' -and (Test-Path -LiteralPath global.json)) { '$Name'; exit 0 }; $fail"
}

# $System and $Local are the bodies of the fake system dotnet and of the one already in the user's folder, none when
# empty; $Installed is the body the fake installer writes. $StartPath is the PATH the child starts with, and $Installs,
# $DotnetRoot, $Path and $Version are what it must print, with <system> and <local> standing for the two folders in
# each; $Says is text a failing run must print. PowerShell's variable names ignore case, so the folders are $systemDir
# and $localDir, apart from $System and $Local.
function Invoke-Case {
    param([string]$Case, [string]$System, [string]$Local, [string]$Installed, [int]$Expect, [string]$Installs = '',
        [string]$DotnetRoot = '', [string]$Path = '<system>', [string]$Version = '', [string]$Says = '', [switch]$Twice,
        [string]$StartPath = '<system>')
    $base = Join-Path ([IO.Path]::GetTempPath()) "env-test-$([guid]::NewGuid().ToString('N'))"
    $root = Join-Path $base 'repo'
    $systemDir = Join-Path $base 'system'
    $localDir = Join-Path $base 'local'
    $elsewhere = Join-Path $base 'elsewhere'
    $calls = Join-Path $base 'calls.txt'
    try {
        foreach ($folder in $root, $systemDir, $elsewhere) { New-Item -ItemType Directory -Path $folder | Out-Null }
        Set-Content -LiteralPath (Join-Path $root 'global.json') -Value '{}'
        if ($System) { Set-Content -LiteralPath (Join-Path $systemDir 'dotnet.ps1') -Value $System }
        if ($Local) {
            New-Item -ItemType Directory -Path $localDir | Out-Null
            Set-Content -LiteralPath (Join-Path $localDir 'dotnet.ps1') -Value $Local
        }
        $body = $Installed -replace "'", "''"
        $install = "{ param(`$Folder) Add-Content -LiteralPath '$calls' -Value `$Folder; " +
            "`$env:PATH = `$Folder + [IO.Path]::PathSeparator + `$env:PATH; " +
            "New-Item -ItemType Directory -Force -Path `$Folder | Out-Null; " +
            "Set-Content -LiteralPath (Join-Path `$Folder 'dotnet.ps1') -Value '$body' }"
        # As the workflow runs a prelude: dot-sourced, and failed by a throw, by $? or by $LASTEXITCODE.
        $load = "try { . '$script' -Root '$root' -InstallDir '$localDir' -Install $install } " +
            "catch { ""threw: `$_""; exit 2 }; if (-not `$? -or `$LASTEXITCODE) { 'failed'; exit 3 }"
        $start = $StartPath.Replace('<system>', $systemDir).Replace('<local>', $localDir)
        $command = @(
            "Set-Location -LiteralPath '$elsewhere'; `$env:PATH = '$start'; Remove-Item Env:DOTNET_ROOT -ErrorAction Ignore"
            $load
            if ($Twice) { $load }
            "'installs=' + (@(Get-Content -LiteralPath '$calls' -ErrorAction Ignore) -join ',')"
            "'DOTNET_ROOT=' + `$env:DOTNET_ROOT; 'PATH=' + `$env:PATH; 'preference=' + `$ErrorActionPreference"
            "Set-Location -LiteralPath '$root'; 'version=' + (dotnet --version)"
        ) -join "`n"
        $output = @(pwsh -NoProfile -NonInteractive -Command $command 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
        if ($code -ne $Expect) { "FAILED: $Case exited $code instead of $Expect. Output: $($output -join ' | ')"; exit 1 }
        if ($Expect -eq 0) {
            $expected = @("installs=$Installs", "DOTNET_ROOT=$DotnetRoot", "PATH=$Path", 'preference=Continue', "version=$Version") |
                ForEach-Object { $_.Replace('<system>', $systemDir).Replace('<local>', $localDir) }
            if (($output -join "`n") -cne ($expected -join "`n")) { "FAILED: $Case printed: $($output -join ' | ')"; exit 1 }
        }
        elseif (-not ($output -join "`n").Contains($Says)) { "FAILED: $Case did not print '$Says'. Output: $($output -join ' | ')"; exit 1 }
        "ok: $Case"
    }
    finally { if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force } }
}

$both = "<local>$([IO.Path]::PathSeparator)<system>"
Invoke-Case 'a dotnet on PATH that runs the SDK' -System (Pass system) -Expect 0 -Version system
Invoke-Case 'an SDK in the user''s folder' -System $fail -Local (Pass local) -Expect 0 -DotnetRoot '<local>' -Path $both -Version local
Invoke-Case 'no SDK that global.json selects' -System $fail -Installed (Pass local) -Expect 0 -Installs '<local>' -DotnetRoot '<local>' `
    -Path $both -Version local
Invoke-Case 'no dotnet on PATH' -Installed (Pass local) -Expect 0 -Installs '<local>' -DotnetRoot '<local>' -Path $both -Version local
Invoke-Case 'a second run in the same session' -System $fail -Installed (Pass local) -Expect 0 -Installs '<local>' `
    -DotnetRoot '<local>' -Path $both -Version local -Twice
Invoke-Case 'an install that leaves no SDK' -System $fail -Installed $fail -Expect 2 -Says 'threw: dotnet --version fails in'
# No -Install: build/env.ps1 runs Install-Dotnet.ps1 -InstallDir from its own folder. The real build/Install-Dotnet.ps1
# must declare -InstallDir, and a copy of build/env.ps1 in a fake repository's build folder, called without -Root, runs
# a stub Install-Dotnet.ps1 beside it that takes only -InstallDir, records it and installs as the fake installer does.
& {
    $case = 'the default installer, build/Install-Dotnet.ps1'
    $installer = Join-Path $PSScriptRoot 'Install-Dotnet.ps1'
    if (-not (Test-Path -LiteralPath $installer)) { "FAILED: $case, $installer is missing."; exit 1 }
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
    if ('InstallDir' -notin $ast.ParamBlock.Parameters.Name.VariablePath.UserPath) {
        "FAILED: $case, $installer declares no -InstallDir."; exit 1
    }
    $base = Join-Path ([IO.Path]::GetTempPath()) "env-test-$([guid]::NewGuid().ToString('N'))"
    $root = Join-Path $base 'repo'
    $build = Join-Path $root 'build'
    $systemDir = Join-Path $base 'system'
    $localDir = Join-Path $base 'local'
    $elsewhere = Join-Path $base 'elsewhere'
    $calls = Join-Path $base 'calls.txt'
    try {
        foreach ($folder in $build, $systemDir, $elsewhere) { New-Item -ItemType Directory -Path $folder | Out-Null }
        Set-Content -LiteralPath (Join-Path $root 'global.json') -Value '{}'
        Set-Content -LiteralPath (Join-Path $systemDir 'dotnet.ps1') -Value $fail
        Copy-Item -LiteralPath $script -Destination $build
        $body = (Pass local) -replace "'", "''"
        Set-Content -LiteralPath (Join-Path $build 'Install-Dotnet.ps1') -Value @(
            '[CmdletBinding()]'
            'param([Parameter(Mandatory)][string]$InstallDir)'
            "Add-Content -LiteralPath '$calls' -Value `$InstallDir"
            "`$env:PATH = `$InstallDir + [IO.Path]::PathSeparator + `$env:PATH"
            "New-Item -ItemType Directory -Force -Path `$InstallDir | Out-Null"
            "Set-Content -LiteralPath (Join-Path `$InstallDir 'dotnet.ps1') -Value '$body'"
        )
        $load = "try { . '$(Join-Path $build 'env.ps1')' -InstallDir '$localDir' } " +
            "catch { ""threw: `$_""; exit 2 }; if (-not `$? -or `$LASTEXITCODE) { 'failed'; exit 3 }"
        $command = @(
            "Set-Location -LiteralPath '$elsewhere'; `$env:PATH = '$systemDir'; Remove-Item Env:DOTNET_ROOT -ErrorAction Ignore"
            $load
            "'installs=' + (@(Get-Content -LiteralPath '$calls' -ErrorAction Ignore) -join ',')"
            "'DOTNET_ROOT=' + `$env:DOTNET_ROOT; 'PATH=' + `$env:PATH; 'preference=' + `$ErrorActionPreference"
            "Set-Location -LiteralPath '$root'; 'version=' + (dotnet --version)"
        ) -join "`n"
        $output = @(pwsh -NoProfile -NonInteractive -Command $command 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
        $expected = @("installs=$localDir", "DOTNET_ROOT=$localDir", "PATH=$localDir$([IO.Path]::PathSeparator)$systemDir",
            'preference=Continue', 'version=local')
        if ($code -or ($output -join "`n") -cne ($expected -join "`n")) {
            "FAILED: $case exited $code and printed: $($output -join ' | ')"; exit 1
        }
        "ok: $case"
    }
    finally { if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force } }
}
# The throw after an install that leaves no SDK carries the exit code and what the fake dotnet printed.
Invoke-Case 'an install that leaves no SDK, with what dotnet printed' -System $fail -Installed $fail -Expect 2 `
    -Says 'It exited 145 and printed: A compatible .NET SDK was not found.'
# PATH holds the system folder, then the user's folder with a trailing separator and a folder whose name only starts
# with the user's folder's: the user's folder goes first and once, and that other folder stays.
$list = [IO.Path]::PathSeparator
$slash = [IO.Path]::DirectorySeparatorChar
Invoke-Case 'the user''s folder already on PATH' -System $fail -Local (Pass local) -Expect 0 -DotnetRoot '<local>' `
    -StartPath "<system>$list<local>$slash$list<local>-other" -Path "<local>$list<system>$list<local>-other" -Version local
# Every case passed.
exit 0
