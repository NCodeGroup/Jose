# Copyright © NCode Group
# SPDX-License-Identifier: Apache-2.0

#requires -version 7
<#
.SYNOPSIS
    Checks the build guards of Directory.Build.targets and build/NCode.Jose.Boundary.targets (ADR-1538, ADR-1549,
    ADR-1559, ADR-1589, ADR-1592, ADR-1612, ADR-1687, ADR-1698) against fixture projects.

.DESCRIPTION
    Copies the repository's Directory.Build.targets and build/NCode.Jose.Boundary.targets into a folder of its own under
    artifacts/ and writes SDK-less projects, and C# sources for them, that set the properties and items of each case
    and import the copy. A project without an SDK needs no restore, so the check builds nothing of the repository: each
    case runs one guard's target on one project and asserts the exit code and, for a refusal, the record the target's
    message cites, as NCodeGroup/identity's build/tests/build-guards.tests.ps1 does for its copies of these guards. It
    prints FAILED with the first case that fails and exits 1, and exits 0 when every case passes, as
    build/Test-AssertSampleKeys.ps1 does, so its exit code is its result both in a child pwsh and in the caller's
    session, where build/gate.ps1 reads $LASTEXITCODE after it. build/gate.ps1 runs it after
    build/Test-BuildGuardsExit.ps1, which tests offline that a failed case exits 1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$repositoryTargets = Join-Path $root 'Directory.Build.targets'
$boundaryTargets = Join-Path $PSScriptRoot 'NCode.Jose.Boundary.targets'
$fixtureRoot = Join-Path $root 'artifacts' "build-guards-$([guid]::NewGuid().ToString('N'))"
$testCount = 0
$projectCount = 0
$sourceCount = 0

# Writes a project that sets the given lines and then imports the copied targets, which sit two folders above it.
function New-GuardProject([string]$Folder, [string[]]$Lines, [string]$ProjectName, [string]$ProjectFolder = 'Guard') {
    $directory = Join-Path $fixtureRoot $Folder $ProjectFolder
    $null = New-Item -ItemType Directory -Force -Path $directory
    if ($ProjectName -eq '') {
        $script:projectCount++
        $ProjectName = "Case$($script:projectCount)"
    }
    $path = Join-Path $directory "$ProjectName.proj"
    $body = ($Lines | ForEach-Object { "  $_`n" }) -join ''
    Set-Content -LiteralPath $path -Value "<Project>`n$body  <Import Project=`"..\..\Directory.Build.targets`" />`n</Project>`n" -NoNewline -Encoding utf8NoBOM
    return $path
}

# A child process, so the project's errors stay in it. A wrapped error is joined onto one line.
function Invoke-Guard([string]$Path, [string]$Target) {
    $output = & dotnet msbuild $Path "-t:$Target" -nologo -v:q 2>&1 | Out-String
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = ($output -replace '\r?\n\s*', ' ').Trim() }
}

function Pass([string]$Name) {
    $script:testCount++
    Write-Host "PASS: $Name"
}

function Assert-Passes([string]$Name, [string]$Target, [string]$Folder, [string[]]$Lines, [string]$ProjectName = '', [string]$ProjectFolder = 'Guard') {
    $path = New-GuardProject $Folder $Lines $ProjectName $ProjectFolder
    $run = Invoke-Guard $path $Target
    if ($run.ExitCode -ne 0) {
        throw "Test '$Name' expected $Target to pass, got exit code $($run.ExitCode): $($run.Output)"
    }
    Pass $Name
}

function Assert-Refuses([string]$Name, [string]$Target, [string]$Folder, [string[]]$Lines, [string]$Adr, [string]$ProjectFolder = 'Guard', [string]$ProjectName = '') {
    $path = New-GuardProject $Folder $Lines $ProjectName $ProjectFolder
    $run = Invoke-Guard $path $Target
    if ($run.ExitCode -eq 0 -or -not $run.Output.Contains($Adr, [StringComparison]::Ordinal)) {
        throw "Test '$Name' expected $Target to refuse with $Adr, got exit code $($run.ExitCode): $($run.Output)"
    }
    Pass $Name
}

# Writes a C# source file with the given text and returns the item that compiles it.
function New-GuardSource([string]$Text) {
    $directory = Join-Path $fixtureRoot 'sources'
    $null = New-Item -ItemType Directory -Force -Path $directory
    $script:sourceCount++
    $path = Join-Path $directory "Source$($script:sourceCount).cs"
    Set-Content -LiteralPath $path -Value $Text -NoNewline -Encoding utf8NoBOM
    return "<ItemGroup><Compile Include=`"$path`" /></ItemGroup>"
}

try {
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $fixtureRoot 'build')
    Copy-Item -LiteralPath $repositoryTargets -Destination (Join-Path $fixtureRoot 'Directory.Build.targets')
    Copy-Item -LiteralPath $boundaryTargets -Destination (Join-Path $fixtureRoot 'build' 'NCode.Jose.Boundary.targets')

    $notPackable = '<PropertyGroup><IsPackable>false</IsPackable></PropertyGroup>'

    $analyzer = '<ItemGroup><Analyzer Include="x.dll" NuGetPackageId="Microsoft.Extensions.Telemetry.Abstractions" /></ItemGroup>'
    $disable = '<PropertyGroup><DisableMicrosoftExtensionsLoggingSourceGenerator>true</DisableMicrosoftExtensionsLoggingSourceGenerator></PropertyGroup>'
    $target = 'RejectLoggingGeneratorReplacement'
    Assert-Refuses 'a src project with the telemetry analyzer is refused' $target 'src' @($analyzer) 'ADR-1559'
    Assert-Refuses 'a src project that disables the logging generator is refused' $target 'src' @($disable) 'ADR-1559'
    Assert-Passes 'a src project that keeps the logging generator passes' $target 'src' @()
    Assert-Passes 'a tests project may carry the telemetry analyzer' $target 'tests' @($notPackable, $analyzer)

    $net10 = '<PropertyGroup><TargetFrameworkIdentifier>.NETCoreApp</TargetFrameworkIdentifier><TargetFrameworkVersion>v10.0</TargetFrameworkVersion></PropertyGroup>'
    $diAbstractions11 = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="Microsoft.Extensions.DependencyInjection.Abstractions" NuGetPackageVersion="11.0.0" /></ItemGroup>'
    $systemTextJson11 = '<ItemGroup><ReferencePath Include="y.dll" NuGetPackageId="System.Text.Json" NuGetPackageVersion="11.0.0" /></ItemGroup>'
    $logging6 = '<ItemGroup><ReferencePath Include="z.dll" NuGetPackageId="Microsoft.Extensions.Logging.Abstractions" NuGetPackageVersion="6.0.0" /></ItemGroup>'
    $target = 'RequireRuntimeBand'
    Assert-Refuses 'a src project on a band package of a later major is refused' $target 'src' @($net10, $diAbstractions11) 'ADR-1559'
    Assert-Refuses 'a src project on System.Text.Json of another major is refused' $target 'src' @($net10, $systemTextJson11) 'ADR-1559'
    Assert-Refuses 'a benchmark project on a band package of an earlier major is refused' $target 'benchmarks' @($notPackable, $net10, $logging6) 'ADR-1559'
    Assert-Passes 'a src project on the band passes' $target 'src' @($net10, '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="Microsoft.Extensions.DependencyInjection.Abstractions" NuGetPackageVersion="10.0.15" /></ItemGroup>')
    Assert-Passes 'a dotnet/extensions package keeps its own minor' $target 'tests' @($notPackable, $net10, '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="Microsoft.Extensions.TimeProvider.Testing" NuGetPackageVersion="10.11.1" /></ItemGroup>')
    Assert-Passes 'a package outside the band may be of another major' $target 'src' @($net10, '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="NCode.PropertyBag" NuGetPackageVersion="11.0.0" /></ItemGroup>')
    Assert-Passes 'a reference that is no package passes' $target 'src' @($net10, '<ItemGroup><ReferencePath Include="x.dll" /></ItemGroup>')
    Assert-Passes 'a project that is not .NETCoreApp passes' $target 'analyzers' @($notPackable, '<PropertyGroup><TargetFrameworkIdentifier>.NETStandard</TargetFrameworkIdentifier><TargetFrameworkVersion>v2.0</TargetFrameworkVersion></PropertyGroup>', $diAbstractions11)

    $source = '<ItemGroup><Compile Include="Guard.cs" /></ItemGroup>'
    $intermediate = '<PropertyGroup><BaseIntermediateOutputPath>obj\</BaseIntermediateOutputPath></PropertyGroup>'
    $generated = '<ItemGroup><Compile Include="obj\Generated.cs" /></ItemGroup>'
    $described = '<PropertyGroup><Description>A package the guards check.</Description></PropertyGroup>'
    $placeholder = '<PropertyGroup><PackageDescription>Package Description</PackageDescription></PropertyGroup>'
    # MSBuild reads a Description of spaces alone as empty, but keeps the spaces after an expansion and around text, so
    # the next two fixtures are refused only because the guard trims the description.
    $blankDescription = '<PropertyGroup><Description>$(NoDescription)   </Description></PropertyGroup>'
    $placeholderDescription = '<PropertyGroup><Description>  Package Description  </Description></PropertyGroup>'
    $target = 'RequirePackingFollowsFolder'
    # Every src project of the cases below has a readme and a description, apart from the one in its own folder that
    # has no readme and the ones that test the description.
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $fixtureRoot 'src' 'Guard')
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src' 'Guard' 'README.md') -Value "# Guard`n" -NoNewline -Encoding utf8NoBOM
    Assert-Refuses 'a src project that does not pack is refused' $target 'src' @($described, $notPackable, $source) 'ADR-1559'
    Assert-Refuses 'a tests project that leaves packing unset is refused' $target 'tests' @() 'ADR-1559'
    Assert-Refuses 'a src project without a README.md is refused' $target 'src' @($described, $source) 'add README.md beside the project file (ADR-1559)' 'NoReadme'
    Assert-Refuses 'a src project without code of its own is refused' $target 'src' @($described) 'every package carries code of its own: add the code'
    Assert-Refuses 'a src project whose only code is generated under obj is refused' $target 'src' @($described, $intermediate, $generated) 'every package carries code of its own: add the code'
    Assert-Refuses 'a src project without a description is refused' $target 'src' @($source) 'set Description in the project file (ADR-1589)'
    Assert-Refuses 'a src project whose description is the SDK placeholder is refused' $target 'src' @($placeholder, $source) 'set Description in the project file (ADR-1589)'
    Assert-Refuses 'a src project whose description is blank is refused' $target 'src' @($blankDescription, $source) 'set Description in the project file (ADR-1589)'
    Assert-Refuses 'a src project whose Description is the SDK placeholder between spaces is refused' $target 'src' @($placeholderDescription, $source) 'set Description in the project file (ADR-1589)'
    Assert-Refuses 'a src project whose placeholder PackageDescription wins over its Description is refused' $target 'src' @($described, $placeholder, $source) 'set Description in the project file (ADR-1589)'
    Assert-Passes 'a src project that leaves packing unset passes' $target 'src' @($described, $source)
    Assert-Passes 'a src project with code beside generated code passes' $target 'src' @($described, $intermediate, $generated, $source)
    Assert-Passes 'a tests project that does not pack passes' $target 'tests' @($notPackable)
    Assert-Passes 'a benchmarks project that does not pack passes' $target 'benchmarks' @($notPackable)
    Assert-Passes 'an analyzers project that does not pack passes' $target 'analyzers' @($notPackable)
    # IsPackable false that a project takes from a property, as from its folder's Directory.Build.props, is false to
    # MSBuild but not to build/Update-Baseline.ps1 and .template/Test-Readme.ps1, which read only the project file
    # (ADR-1687).
    $inheritedNotPackable = '<PropertyGroup><FolderIsPackable>false</FolderIsPackable><IsPackable>$(FolderIsPackable)</IsPackable></PropertyGroup>'
    Assert-Refuses 'an analyzers project that does not set IsPackable to false in its own file is refused' $target 'analyzers' @($inheritedNotPackable) 'each counts a project that does not as a package (ADR-1687)'
    Assert-Passes 'a test project whose name ends in .Tests may take IsPackable false from its folder' $target 'tests' @($inheritedNotPackable) 'NCode.Jose.Sample.Tests'

    $allowUnsafe = '<PropertyGroup><AllowUnsafeBlocks>true</AllowUnsafeBlocks></PropertyGroup>'
    $allowUnsafeYes = '<PropertyGroup><AllowUnsafeBlocks>yes</AllowUnsafeBlocks></PropertyGroup>'
    $disallowUnsafe = '<PropertyGroup><AllowUnsafeBlocks>False</AllowUnsafeBlocks></PropertyGroup>'
    $target = 'RejectUnsafeCode'
    Assert-Refuses 'a src project that allows unsafe code is refused' $target 'src' @($allowUnsafe) 'ADR-1612'
    Assert-Refuses 'a tests project that allows unsafe code is refused' $target 'tests' @($notPackable, $allowUnsafe) 'ADR-1612'
    Assert-Refuses 'a project that allows unsafe code with yes, which MSBuild reads as true, is refused' $target 'src' @($allowUnsafeYes) 'ADR-1612'
    Assert-Passes 'a src project that leaves AllowUnsafeBlocks unset passes' $target 'src' @()
    Assert-Passes 'a src project that sets AllowUnsafeBlocks to False passes' $target 'src' @($disallowUnsafe)

    $aspNetCore = '<ItemGroup><PackageReference Include="Microsoft.AspNetCore.Http.Abstractions" /></ItemGroup>'
    $sharedFramework = '<ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" /></ItemGroup>'
    $kmsSdk = '<ItemGroup><PackageReference Include="AWSSDK.KeyManagementService" /></ItemGroup>'
    $allowedPackages = '<ItemGroup><PackageReference Include="NCode.Buffers" /><PackageReference Include="NCode.Registration" /><PackageReference Include="Microsoft.Extensions.Logging.Abstractions" /><PackageReference Include="JetBrains.Annotations" PrivateAssets="All" /><FrameworkReference Include="Microsoft.NETCore.App" IsImplicitlyDefined="true" /></ItemGroup>'
    $globalAnalyzer = '<ItemGroup><GlobalPackageReference Include="Microsoft.CodeAnalysis.BannedApiAnalyzers" /><PackageReference Include="Microsoft.CodeAnalysis.BannedApiAnalyzers" /></ItemGroup>'
    $testReferences = '<ItemGroup><PackageReference Include="Moq" /><PackageReference Include="xunit" /></ItemGroup>'
    $secretsContracts = '<ItemGroup><PackageReference Include="NCode.Secrets.Abstractions" /></ItemGroup>'
    $secretsImplementation = '<ItemGroup><PackageReference Include="NCode.Secrets" /></ItemGroup>'
    $target = 'RequireNCodeJoseBoundary'
    Assert-Refuses 'a package that references an ASP.NET Core package is refused' $target 'src' @($aspNetCore) 'ADR-1549' 'Guard' 'NCode.Jwt'
    Assert-Refuses 'a package that references a shared framework is refused' $target 'src' @($sharedFramework) 'ADR-1549' 'Guard' 'NCode.Jwt'
    $desktopFramework = '<ItemGroup><FrameworkReference Include="Microsoft.WindowsDesktop.App" /></ItemGroup>'
    Assert-Passes 'the ASP.NET Core package may reference the ASP.NET Core shared framework' $target 'src' @($sharedFramework) 'NCode.Jwt.AspNetCore'
    Assert-Refuses 'the ASP.NET Core package that references another shared framework is refused' $target 'src' @($desktopFramework) 'ADR-1621' 'Guard' 'NCode.Jwt.AspNetCore'
    Assert-Refuses 'the ASP.NET Core package that references an ASP.NET Core package is refused' $target 'src' @($aspNetCore) 'ADR-1549' 'Guard' 'NCode.Jwt.AspNetCore'
    Assert-Passes 'a test project may reference the ASP.NET Core shared framework' $target 'tests' @($notPackable, $sharedFramework) 'NCode.Jwt.AspNetCore.Tests'
    Assert-Refuses 'a package that references a key management service SDK is refused' $target 'src' @($kmsSdk) 'ADR-1549' 'Guard' 'NCode.Jose'
    Assert-Passes 'a package that references the allowed packages, the registration builder among them, passes' $target 'src' @($allowedPackages) 'NCode.Jose'
    Assert-Passes 'a global package reference reaches no consumer and passes' $target 'src' @($globalAnalyzer) 'NCode.Jose'
    Assert-Passes 'a package that references the key model contracts, NCode.Secrets.Abstractions, passes' $target 'src' @($secretsContracts) 'NCode.Jose.Abstractions'
    Assert-Refuses 'a package that references the key model implementation, NCode.Secrets, is refused' $target 'src' @($secretsImplementation) 'ADR-1549' 'Guard' 'NCode.Jose'
    Assert-Passes 'a test project may reference any package' $target 'tests' @($notPackable, $testReferences) 'NCode.Jose.Tests'
    $httpPackages = '<ItemGroup><PackageReference Include="Microsoft.Extensions.Http" /><PackageReference Include="Polly.Core" /></ItemGroup>'
    Assert-Passes 'the discovery package may reference the HTTP client factory and Polly.Core' $target 'src' @($httpPackages) 'NCode.Jose.Discovery'
    Assert-Refuses 'a package other than the discovery package that references the HTTP client factory is refused' $target 'src' @($httpPackages) 'ADR-1549' 'Guard' 'NCode.Jwt'
    Assert-Refuses 'the discovery contracts package that references the HTTP client factory is refused' $target 'src' @($httpPackages) 'ADR-1549' 'Guard' 'NCode.Jose.Discovery.Abstractions'
    $httpClientFactory = '<ItemGroup><PackageReference Include="Microsoft.Extensions.Http" /></ItemGroup>'
    Assert-Passes 'the DPoP handler package may reference the HTTP client factory' $target 'src' @($httpClientFactory) 'NCode.Jose.DPoP.Http'
    Assert-Refuses 'the DPoP handler package that references Polly.Core is refused' $target 'src' @($httpPackages) 'ADR-1549' 'Guard' 'NCode.Jose.DPoP.Http'

    $identityNamespace = New-GuardSource "namespace NCode.Identity.Json;`n"
    $prefixOnly = New-GuardSource "namespace NCode.JoseExtras;`n"
    $jsonNamespace = New-GuardSource "namespace NCode.Jose.Json;`n"
    $algorithmsNamespace = New-GuardSource "namespace NCode.Jose.Algorithms;`n"
    $blockNamespace = New-GuardSource "namespace NCode.Jose.Tests.Algorithms`n{`n}`n"
    $benchmarkNamespace = New-GuardSource "namespace NCode.Jose.EdDsa.Benchmarks;`n"
    $identityRoot = '<PropertyGroup><RootNamespace>NCode.Identity.Json</RootNamespace></PropertyGroup>'
    $joseRoot = '<PropertyGroup><RootNamespace>NCode.Jose</RootNamespace></PropertyGroup>'
    $target = 'RequireNCodeJoseNamespaces'
    Assert-Refuses 'a package that declares an NCode.Identity namespace is refused' $target 'src' @($identityNamespace) 'ADR-1538' 'Guard' 'NCode.Jose.Json'
    Assert-Refuses 'a namespace that only begins with the package ID''s text is refused' $target 'src' @($prefixOnly) 'ADR-1538' 'Guard' 'NCode.Jose'
    Assert-Refuses 'a package whose root namespace is outside its package ID is refused' $target 'src' @($identityRoot, $jsonNamespace) 'ADR-1538' 'Guard' 'NCode.Jose.Json'
    Assert-Refuses 'a test project that declares an NCode.Identity namespace is refused' $target 'tests' @($notPackable, $identityNamespace) 'ADR-1538' 'Guard' 'NCode.Jose.Json.Tests'
    Assert-Passes 'an abstractions package declares namespaces under its ID without .Abstractions' $target 'src' @($joseRoot, $algorithmsNamespace) 'NCode.Jose.Abstractions'
    Assert-Passes 'a test project declares block namespaces under its package ID' $target 'tests' @($notPackable, $blockNamespace) 'NCode.Jose.Tests'
    Assert-Passes 'the benchmark project declares namespaces under its name' $target 'benchmarks' @($notPackable, $benchmarkNamespace) 'NCode.Jose.EdDsa.Benchmarks'
    Assert-Passes 'the analyzer tests, whose sources hold other namespaces as test input, pass' $target 'tests' @($notPackable, $identityNamespace) 'NCode.Jose.Analyzers.Tests'

    # src/Guard/README.md, written for the packing cases, has no trimming section; src/AotReadme's README.md has one.
    $aotCompatible = '<PropertyGroup><IsAotCompatible>true</IsAotCompatible></PropertyGroup>'
    $notAotCompatible = '<PropertyGroup><IsAotCompatible>false</IsAotCompatible></PropertyGroup>'
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $fixtureRoot 'src' 'AotReadme')
    Set-Content -LiteralPath (Join-Path $fixtureRoot 'src' 'AotReadme' 'README.md') -Value "# Guard`n`n## Trimming and Native AOT`n`nIt reads types by reflection.`n" -NoNewline -Encoding utf8NoBOM
    $target = 'RequireAotCompatibility'
    Assert-Refuses 'a src project that leaves IsAotCompatible unset is refused' $target 'src' @() 'ADR-1647'
    Assert-Refuses 'a src project that sets IsAotCompatible to false without a trimming section is refused' $target 'src' @($notAotCompatible) 'ADR-1647'
    Assert-Refuses 'a src project without a README.md that leaves IsAotCompatible unset is refused' $target 'src' @() 'ADR-1647' 'NoAotReadme'
    Assert-Passes 'a src project that sets IsAotCompatible to true passes' $target 'src' @($aotCompatible)
    Assert-Passes 'a src project whose README.md has a trimming section passes' $target 'src' @($notAotCompatible) '' 'AotReadme'
    Assert-Passes 'a tests project that leaves IsAotCompatible unset passes' $target 'tests' @($notPackable)

    # The package's version comes from PackageVersion, and each reference's from the metadata a resolved package's
    # ReferencePath item carries. A project reference to another package of the product carries the version its restore
    # saw and no NuGetSourceType, so the guard skips it (ADR-1698).
    $version1 = '<PropertyGroup><PackageVersion>1.0.0</PackageVersion></PropertyGroup>'
    $releaseCandidate = '<PropertyGroup><PackageVersion>1.0.0-rc.1</PackageVersion></PropertyGroup>'
    $version2 = '<PropertyGroup><PackageVersion>2.0.0</PackageVersion></PropertyGroup>'
    $version076 = '<PropertyGroup><PackageVersion>0.76.0</PackageVersion></PropertyGroup>'
    $buildBetweenReleases = '<PropertyGroup><PackageVersion>0.77.0-g1234abcd</PackageVersion></PropertyGroup>'
    $ncodeZero = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="NCode.Buffers" NuGetPackageVersion="0.9.0" NuGetSourceType="Package" /></ItemGroup>'
    $ncodeBeta = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="NCode.Registration" NuGetPackageVersion="1.0.0-beta.1" NuGetSourceType="Package" /></ItemGroup>'
    $ncodeZeroAndBeta = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="NCode.Buffers" NuGetPackageVersion="0.9.0" NuGetSourceType="Package" /><ReferencePath Include="y.dll" NuGetPackageId="NCode.Registration" NuGetPackageVersion="1.0.0-beta.1" NuGetSourceType="Package" /></ItemGroup>'
    $ncodeStable = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="NCode.Registration" NuGetPackageVersion="1.0.0" NuGetSourceType="Package" /><ReferencePath Include="y.dll" NuGetPackageId="NCode.Secrets.Abstractions" NuGetPackageVersion="1.1.0" NuGetSourceType="Package" /></ItemGroup>'
    $otherZero = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="SharpFuzz" NuGetPackageVersion="0.9.0" NuGetSourceType="Package" /></ItemGroup>'
    $productProject = '<ItemGroup><ReferencePath Include="x.dll" NuGetPackageId="NCode.Jose.Json" NuGetPackageVersion="0.76.0" ReferenceSourceTarget="ProjectReference" /></ItemGroup>'
    $target = 'RequireStableNCodeDependencies'
    Assert-Refuses 'a 1.0.0 package over an NCodeGroup package of major 0 is refused' $target 'src' @($version1, $ncodeZero) 'it resolves these below 1.0.0: NCode.Buffers 0.9.0.'
    Assert-Refuses 'a release candidate over an NCodeGroup package of major 0 is refused' $target 'src' @($releaseCandidate, $ncodeZero) 'ADR-1698'
    Assert-Refuses 'a 2.0.0 package over an NCodeGroup 1.0.0 prerelease is refused' $target 'src' @($version2, $ncodeBeta) 'it resolves these below 1.0.0: NCode.Registration 1.0.0-beta.1.'
    Assert-Refuses 'a 1.0.0 package over two NCodeGroup packages below 1.0.0 is refused, naming both' $target 'src' @($version1, $ncodeZeroAndBeta) 'it resolves these below 1.0.0: NCode.Buffers 0.9.0, NCode.Registration 1.0.0-beta.1.'
    Assert-Passes 'a 0.76.0 package over an NCodeGroup package of major 0 passes' $target 'src' @($version076, $ncodeZero)
    Assert-Passes 'a build between two 0.y.z releases over an NCodeGroup package of major 0 passes' $target 'src' @($buildBetweenReleases, $ncodeZero)
    Assert-Passes 'a release candidate over NCodeGroup packages of 1.0.0 or later passes' $target 'src' @($releaseCandidate, $ncodeStable)
    Assert-Passes 'a 1.0.0 package over another publisher''s package of major 0 passes' $target 'src' @($version1, $otherZero)
    Assert-Passes 'a 1.0.0 package over a project reference of the product passes' $target 'src' @($version1, $productProject)
    Assert-Passes 'a tests project of major 1 over an NCodeGroup package of major 0 passes' $target 'tests' @($notPackable, $version1, $ncodeZero)
}
catch {
    # The failed case is printed and the exit code is 1, so a caller that runs this script in its own session, as
    # build/gate.ps1 does, reads the result from $LASTEXITCODE, as it does for its other checks.
    Write-Host "FAILED: $_"
    exit 1
}
finally {
    if (Test-Path -LiteralPath $fixtureRoot) {
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
    }
}

Write-Host "Build guards: $testCount tests passed."
# Each case runs dotnet msbuild, so without this exit the caller's $LASTEXITCODE would be the last case's, which a
# refusal sets to 1.
exit 0
