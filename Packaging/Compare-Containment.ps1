# SPDX-License-Identifier: GPL-3.0-only
# Compare local guest evidence against independently recorded hashes without executing the bundle.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ManifestHash,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$GuardHash,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ZipHash
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$live=Split-Path $PSScriptRoot
$expected=@{'source.txt'=$ManifestHash; 'publish\Guard.dll'=$GuardHash; 'Input\Checks.zip'=$ZipHash}
foreach($name in $expected.Keys){
    if((Get-FileHash -LiteralPath (Join-Path $Bundle $name) -Algorithm SHA256).Hash -ne $expected[$name]){
        throw "Evidence digest mismatch for $name"
    }
}
$recorded=@{}
foreach($line in Get-Content -LiteralPath (Join-Path $Bundle 'source.txt') -Encoding ascii){
    if($line -notmatch '^([a-f0-9]{64})  (.+)$' -or $recorded.ContainsKey($Matches[2])){
        throw 'Invalid or duplicate source entry.'
    }
    $recorded[$Matches[2]]=$Matches[1]
}
# Derive paths from the workspace. Manifest entries are never used as file paths.
$current=@('Directory.Build.props')
foreach($project in 'Guard','ContainmentChecks','SandboxLab\Control'){
    $current+=@(Get-ChildItem -LiteralPath (Join-Path $live $project) -File |
        Where-Object Extension -In '.cs','.csproj' | ForEach-Object {Join-Path $project $_.Name})
}
$differences=@(
    foreach($path in $current){
        if(!$recorded.ContainsKey($path)){"Added $path"}
        elseif((Get-FileHash -LiteralPath (Join-Path $live $path) -Algorithm SHA256).Hash -ne $recorded[$path]){
            "Changed $path"
        }
    }
    foreach($path in $recorded.Keys){if($path -notin $current){"Removed $path"}}
)
if($differences.Count){throw ("Retest required. " + ($differences -join ', '))}
"Recorded artifacts and $($current.Count) build inputs match. This does not verify behavior."
