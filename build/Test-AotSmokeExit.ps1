# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Tests build/Test-AotSmoke.ps1 against a fake publish and a fake application, offline.
.DESCRIPTION
    Each case runs the check in a child pwsh against a temporary root, with a fake publish command in place of dotnet
    publish and a PowerShell script in place of the native application, and checks its exit code and output: an
    application that exits 0 and prints exactly the expected lines passes; a failing publish, a publish that writes no
    application, an application that exits non-zero, one that prints another line and one that prints a line in
    another letter case each fail with their own message. Exits 1 on the first failed check. build/gate.ps1 runs it.
#>
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Test-AotSmoke.ps1'
$name = 'NCode.Jose.AotSmoke.ps1'
$lines = "'jws: ok'; 'jwe: ok'; 'jwk set: ok'; 'jwt: ok'; 'jwt profiles: ok'; 'sd-jwt: ok'; 'sd-jwt vc: ok'; 'cose: ok'; 'cwt: ok'; 'status lists: ok'; 'AOT smoke: PASSED'"

# $Application is the body of the fake application, none when empty; $PublishExit is the fake publish's exit code;
# $Expect is the check's exit code, and $Says is text its output must hold.
function Invoke-Case {
    param([string]$Case, [string]$Application, [int]$PublishExit = 0, [int]$Expect, [string]$Says)
    $root = Join-Path ([IO.Path]::GetTempPath()) "aot-smoke-test-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        $source = Join-Path $root 'application.ps1'
        if ($Application) { Set-Content -LiteralPath $source -Value $Application }
        # The fake publish copies the fake application, when there is one, into the folder the check gives it.
        $publish = "{ param(`$Output) New-Item -ItemType Directory -Force -Path `$Output | Out-Null; " +
            "if (Test-Path -LiteralPath '$source') { Copy-Item -LiteralPath '$source' -Destination (Join-Path `$Output '$name') }; " +
            "`$global:LASTEXITCODE = $PublishExit }"
        $command = "& '$script' -Root '$root' -Name '$name' -Publish $publish"
        $output = @(pwsh -NoProfile -NonInteractive -Command $command 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
        if ($code -ne $Expect) { "FAILED: $Case exited $code instead of $Expect. Output: $($output -join ' | ')"; exit 1 }
        if (-not ($output -join "`n").Contains($Says)) { "FAILED: $Case did not print '$Says'. Output: $($output -join ' | ')"; exit 1 }
        "ok: $Case"
    }
    finally { Remove-Item -LiteralPath $root -Recurse -Force }
}

$other = 'AOT smoke: FAILED: the application printed other lines than'
Invoke-Case 'an application that prints the expected lines' -Application "$lines; exit 0" -Expect 0 -Says 'AOT smoke: PASSED'
Invoke-Case 'a failing publish' -Application "$lines; exit 0" -PublishExit 3 -Expect 1 -Says 'AOT smoke: FAILED: dotnet publish exited 3.'
Invoke-Case 'a publish that writes no application' -Expect 1 -Says "AOT smoke: FAILED: the publish wrote no $name."
Invoke-Case 'an application that exits non-zero' -Application "$lines; exit 4" -Expect 1 -Says 'AOT smoke: FAILED: the application exited 4.'
Invoke-Case 'an application that prints another line' -Application "'jws: ok'; 'jwe: ok'; 'jwk set: ok'; 'jwt: ok'; 'jwt profiles: ok'; 'sd-jwt: ok'; 'sd-jwt vc: ok'; 'cose: ok'; 'cwt: FAILED'; 'AOT smoke: PASSED'; exit 0" -Expect 1 -Says $other
Invoke-Case 'an application that prints a line in another letter case' -Application "'jws: ok'; 'jwe: ok'; 'jwk set: ok'; 'jwt: ok'; 'jwt profiles: ok'; 'sd-jwt: ok'; 'sd-jwt vc: ok'; 'cose: ok'; 'cwt: ok'; 'status lists: ok'; 'AOT smoke: passed'; exit 0" -Expect 1 -Says $other
# Every case passed.
exit 0
