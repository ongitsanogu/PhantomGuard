# SPDX-License-Identifier: GPL-3.0-only
# Create and check an unsigned local preview. Does not install or upload it.
[CmdletBinding()]
param(
    [string] $DotNet = 'dotnet.exe',
    [string] $Wix = 'wix.exe',
    [string] $PackageSource
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Get-Item -LiteralPath $PSScriptRoot).Parent.FullName
Push-Location -LiteralPath $root
try {
    [xml] $props = Get-Content -LiteralPath '.\Directory.Build.props' -Raw -Encoding UTF8
    $version = $props.Project.PropertyGroup.Version.Split('-')[0]
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Unexpected release version.' }
    $release = Join-Path $root "dist\$version"
    $output = Join-Path $release 'PhantomGuard'
    if (Test-Path -LiteralPath $release) { throw "Use a clean source checkout for packaging. $release already exists." }
    $installer = '.\Packaging\Installer.wxs'
    if (!(Select-String -LiteralPath $installer -Pattern ('Version = "' + $version + '"') -SimpleMatch -Quiet)) {
        throw 'WiX package version must match Directory.Build.props.'
    }
    $parameters = @('-m:1','-c','Release','-p:UseSharedCompilation=false')
    if ($PackageSource) { $parameters += @('--source',$PackageSource) }
    & $DotNet build '.\PhantomGuard.slnx' @parameters
    if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
    & '.\EngineChecks\bin\Release\net10.0-windows\EngineChecks.exe'
    if ($LASTEXITCODE -ne 0) { throw 'Engine checks failed.' }
    & '.\EngineChecks\bin\Release\net10.0-windows\EngineChecks.exe' --launch-lab
    if ($LASTEXITCODE -ne 0) { throw 'Launch evidence checks failed.' }
    & '.\FileReportChecks\bin\Release\net10.0-windows\EngineChecks.exe' --reports-only
    if ($LASTEXITCODE -ne 0) { throw 'File report checks failed.' }
    & '.\NotificationChecks\bin\Release\net10.0-windows\Checks.exe'
    if ($LASTEXITCODE -ne 0) { throw 'Notification checks failed.' }
    & '.\Checks\bin\Release\net10.0-windows\Checks.exe' --update-checks
    if ($LASTEXITCODE -ne 0) { throw 'Update checks failed.' }
    & '.\Checks\bin\Release\net10.0-windows\Checks.exe'
    if ($LASTEXITCODE -ne 0) { throw 'Interface checks failed.' }
    & $DotNet publish Desktop @parameters -r win-x64 --self-contained true -o $output
    if ($LASTEXITCODE -ne 0) { throw 'Publish failed.' }
    & $DotNet '.\Packaging\bin\Release\net10.0\Release.dll'
    if ($LASTEXITCODE -ne 0) { throw 'ZIP validation failed.' }

    $work = Join-Path $root ('Packaging\obj\verify-' + [Guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $work | Out-Null
    $msi = Join-Path $release 'PhantomGuard-Setup-x64.msi'
    & $Wix build $installer -arch x64 -intermediateFolder $work -pdb (Join-Path $work 'setup.wixpdb') -o $msi
    if ($LASTEXITCODE -ne 0) { throw 'MSI build failed.' }
    $payload = Join-Path $work 'payload'
    & $Wix msi decompile $msi -x $payload -o (Join-Path $work 'package.wxs')
    if ($LASTEXITCODE -ne 0) { throw 'MSI extraction failed.' }
    $actual = @(Get-ChildItem -LiteralPath (Join-Path $payload 'File') -Recurse -File |
        Get-FileHash -Algorithm SHA256 | Select-Object -ExpandProperty Hash)
    $expected = @(Get-ChildItem -LiteralPath $output -Recurse -File | Where-Object Extension -ne '.pdb' |
        Get-FileHash -Algorithm SHA256 | Select-Object -ExpandProperty Hash)
    if ($actual.Count -ne $expected.Count -or (Compare-Object $actual $expected)) { throw 'MSI file digests differ.' }
    Write-Output "Verified all $($actual.Count) archived MSI payload hashes in $work"
    $artifacts = @('PhantomGuard-Portable-x64.zip','PhantomGuard-Setup-x64.msi','PhantomGuard\Source.zip',
        'PhantomGuard\PhantomGuard.exe','PhantomGuard\PhantomGuard.dll','PhantomGuard\Guard.dll')
    $digests = foreach ($name in $artifacts) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $release $name) -Algorithm SHA256).Hash.ToLowerInvariant()
        $hash + '  ' + $name.Replace('\','/')
    }
    $digests | Set-Content -LiteralPath (Join-Path $release 'SHA256SUMS.txt') -Encoding ascii
    Write-Output "Release available in $release"
}
finally {
    Pop-Location
}
