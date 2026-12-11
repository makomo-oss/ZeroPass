#Requires -Version 5.1
<#
.SYNOPSIS
Tests scripts\compare-packages.ps1 on a built package: a copy signed with a
throwaway certificate, and zipped, compares the same as the package; a copy
with one byte changed in a program does not.

.DESCRIPTION
Makes a self-signed code-signing certificate in the current user's store for
the test, and removes it (with its key) at the end. CI runs this on a fresh
machine after building the package.

.PARAMETER Package
The package directory that scripts\package-windows.ps1 made.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$compare = Join-Path $PSScriptRoot 'compare-packages.ps1'
$Package = (Resolve-Path -LiteralPath $Package).Path
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('zeropass-compare-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$thumbprint = $null
try {
    New-Item -ItemType Directory -Path $work | Out-Null

    # 1. Signed and zipped: the same, signatures left out.
    $signed = Join-Path $work 'signed'
    Copy-Item -LiteralPath $Package -Destination $signed -Recurse
    $created = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=ZeroPass comparison test' `
        -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(1)
    $thumbprint = $created.Thumbprint
    # From the store: PowerShell 7 may hand back a copy without the private key.
    $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint"
    $files = @(Get-ChildItem -LiteralPath $signed -Recurse -File | Where-Object { $_.Extension -in '.exe', '.ps1' })
    foreach ($file in $files) {
        $result = Set-AuthenticodeSignature -FilePath $file.FullName -Certificate $certificate -HashAlgorithm SHA256
        if (-not $result.SignerCertificate) { throw "signing $($file.Name) failed: $($result.StatusMessage)" }
    }
    $zip = Join-Path $work 'signed.zip'
    Compress-Archive -Path (Join-Path $signed '*') -DestinationPath $zip
    & $compare -Reference $zip -Candidate $Package
    if ($LASTEXITCODE -ne 0) { throw "a signed copy of the package did not compare the same ($($files.Count) files signed)" }

    # 2. One byte changed in the middle of a program: a difference.
    $changed = Join-Path $work 'changed'
    Copy-Item -LiteralPath $Package -Destination $changed -Recurse
    $program = Join-Path $changed 'zp-vaultd.exe'
    $bytes = [System.IO.File]::ReadAllBytes($program)
    $middle = [int]($bytes.Length / 2)
    $bytes[$middle] = $bytes[$middle] -bxor 1
    [System.IO.File]::WriteAllBytes($program, $bytes)
    & $compare -Reference $Package -Candidate $changed
    if ($LASTEXITCODE -ne 1) { throw 'a program with a changed byte compared the same' }

    Write-Host "compare-packages.ps1 left out the signatures of $($files.Count) files and found the changed byte"
} finally {
    $stored = "Cert:\CurrentUser\My\$thumbprint"
    if ($thumbprint -and (Test-Path -LiteralPath $stored)) {
        try {
            Remove-Item -LiteralPath $stored -DeleteKey -Force
        } catch {
            Remove-Item -LiteralPath $stored -Force
        }
    }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
# The expected difference above left $LASTEXITCODE at 1, and a pwsh step of
# GitHub Actions ends with that code: end with success explicitly.
exit 0
