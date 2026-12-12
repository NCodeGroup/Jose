# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Puts the .NET SDK global.json selects on PATH for the current PowerShell, and first installs it into the user's own
    .NET folder when no dotnet runs it.
.DESCRIPTION
    Dot-source it: . ./build/env.ps1. It is the prelude of the Landing section of AGENTS.md, which the workflow's
    commands dot-source before the gate and each Done-when command. global.json pins an exact SDK patch under
    rollForward latestFeature, which never falls back to an older patch, so a machine with only an older patch fails
    every dotnet command until the pinned one is installed.

    When dotnet --version exits 0 in -Root, where global.json selects the SDK, the script changes nothing. Otherwise it
    sets DOTNET_ROOT to -InstallDir and puts that folder first on PATH, and when dotnet --version still fails, it
    installs the SDK global.json selects and the test runtimes there with build/Install-Dotnet.ps1, which needs no
    administrator for a folder of the user's own. It throws when dotnet --version fails after that. It leaves the
    caller's preferences as they were and $LASTEXITCODE at 0, and, as for any dot-sourced script, its parameters stay
    in the caller's session as variables.
.PARAMETER Root
    The folder whose global.json selects the SDK, where dotnet --version runs; the default is the repository this
    script is in.
.PARAMETER InstallDir
    The user's own .NET folder; the default is the one Microsoft's dotnet-install script installs into,
    %LOCALAPPDATA%\Microsoft\dotnet on Windows and ~/.dotnet elsewhere.
.PARAMETER Install
    The command that installs the SDK into the folder it is passed; the default runs build/Install-Dotnet.ps1
    -InstallDir. The offline test, build/Test-Env.ps1, passes a fake.
.EXAMPLE
    . ./build/env.ps1
#>
[CmdletBinding()]
param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [string]$InstallDir = $(if ($IsWindows) { Join-Path $env:LOCALAPPDATA 'Microsoft' 'dotnet' } else { Join-Path $HOME '.dotnet' }),
    [scriptblock]$Install
)
# A child scope, so the preference and the variables below stay out of the session that dot-sources this script.
& {
    $ErrorActionPreference = 'Stop'
    # PATH and DOTNET_ROOT take a full path, never ~ or one relative to the current folder.
    $dotnetDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)

    # Whether the dotnet PATH finds runs an SDK global.json selects: dotnet --version exits non-zero when none is there.
    function Test-Sdk {
        Push-Location -LiteralPath $Root
        try {
            $null = & dotnet --version 2>&1
            $LASTEXITCODE -eq 0
        }
        catch [Management.Automation.CommandNotFoundException] { $false }
        finally { Pop-Location }
    }

    # Sets DOTNET_ROOT to the user's .NET folder and puts that folder first on PATH, once.
    function Use-DotnetDir {
        $env:DOTNET_ROOT = $dotnetDir
        $folder = $dotnetDir.TrimEnd('\', '/')
        $others = "$env:PATH".Split([IO.Path]::PathSeparator) |
            Where-Object { $_ -and $_.TrimEnd('\', '/') -ne $folder }
        $env:PATH = (@($dotnetDir) + @($others)) -join [IO.Path]::PathSeparator
    }

    if (Test-Sdk) { return }
    Use-DotnetDir
    if (Test-Sdk) { return }
    if ($Install) { & $Install $dotnetDir | Out-Host }
    else { & (Join-Path $PSScriptRoot 'Install-Dotnet.ps1') -InstallDir $dotnetDir | Out-Host }
    # build/Install-Dotnet.ps1 puts the folder on PATH once more.
    Use-DotnetDir
    if (-not (Test-Sdk)) {
        throw "dotnet --version fails in $Root after the SDK global.json selects was installed into $dotnetDir."
    }
}
