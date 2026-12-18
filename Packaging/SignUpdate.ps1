# SPDX-License-Identifier: GPL-3.0-only
# Maintainer only. Run from PowerShell 7 on the signing account.
[CmdletBinding(DefaultParameterSetName='Sign')]
param([Parameter(Mandatory,ParameterSetName='Init')][switch]$Initialize,
      [Parameter(Mandatory,ParameterSetName='Sign')][string]$ReleaseFolder)
$ErrorActionPreference='Stop'
$name='PhantomGuard.Release.v1'
$pin=Join-Path $PSScriptRoot '..\Desktop\UpdateKey.txt'
if($Initialize){
    if((Test-Path $pin) -or [Security.Cryptography.CngKey]::Exists($name)){throw 'Existing update key. Do not replace it.'}
    $options=[Security.Cryptography.CngKeyCreationParameters]::new()
    $options.ExportPolicy=[Security.Cryptography.CngExportPolicies]::None
    $options.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',[BitConverter]::GetBytes(3072),0))
    $key=[Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,$name,$options)
}else{$key=[Security.Cryptography.CngKey]::Open($name)}
$rsa=[Security.Cryptography.RSACng]::new($key)
try{
    $public=[Convert]::ToBase64String($rsa.ExportSubjectPublicKeyInfo())
    if($Initialize){Set-Content -LiteralPath $pin -Value $public -Encoding ascii;return}
    if((Get-Content -LiteralPath $pin -Raw).Trim() -cne $public){throw 'Unexpected public key'}
    $tag='v'+([xml](Get-Content "$PSScriptRoot\..\Directory.Build.props" -Raw)).Project.PropertyGroup.Version
    $version=(Get-Item -LiteralPath "$ReleaseFolder\PhantomGuard\PhantomGuard.exe").VersionInfo.ProductVersion.Split('+')[0]
    if($tag -cne "v$version"){throw 'Wrong build version'}
    foreach($asset in 'PhantomGuard-Setup-x64.msi','PhantomGuard-Portable-x64.zip'){
        $file=Get-Item -LiteralPath (Join-Path $ReleaseFolder $asset)
        $hash=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $message=[Text.Encoding]::ASCII.GetBytes((@('PhantomGuard/v1',$tag,$asset,$file.Length,$hash) -join [char]10))
        $sig=$rsa.SignData($message,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pss)
        "<!-- PhantomGuard-v1 $asset $([Convert]::ToBase64String($sig)) -->"
    }
}finally{$rsa.Dispose();$key.Dispose()}
