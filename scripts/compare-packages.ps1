#Requires -Version 5.1
<#
.SYNOPSIS
Checks that two Windows packages of ZeroPass hold the same files, leaving out
the Authenticode signatures (ADR-0015).

.DESCRIPTION
Each side is a package directory or its .zip: a release downloaded from
GitHub, say, and a package built here from the same commit with
scripts\package-windows.ps1.

Programs (.exe) are compared without their signature: the certificate table
at the end of the file, its entry in the header and the header's checksum
(which signing sets) are left out. Scripts (.ps1) are compared without their
signature block. Every other file must be the same byte for byte, and both
sides must hold the same files.

Exits with 0 if the packages are the same. Otherwise lists what differs and
exits with 1.

.EXAMPLE
.\scripts\compare-packages.ps1 -Reference .\ZeroPass-0.1.0-windows-x64.zip -Candidate .\target\package\ZeroPass-0.1.0-windows-x64
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Reference,
    [Parameter(Mandatory)][string]$Candidate
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# A package directory as it is, or a .zip expanded into a new directory that
# is removed at the end.
function Open-Package([string]$path, [System.Collections.ArrayList]$expanded) {
    $item = Get-Item -LiteralPath $path
    if ($item.PSIsContainer) { return $item.FullName }
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('zeropass-compare-' + [guid]::NewGuid())
    [void]$expanded.Add($dir)
    Expand-Archive -LiteralPath $item.FullName -DestinationPath $dir
    return $dir
}

# The paths of the files under $dir, relative to it, with forward slashes.
function Get-RelativeFiles([string]$dir) {
    $prefix = $dir.TrimEnd('\') + '\'
    Get-ChildItem -LiteralPath $dir -Recurse -File | ForEach-Object {
        $_.FullName.Substring($prefix.Length).Replace('\', '/')
    } | Sort-Object
}

# A program without its signature: cut at the certificate table, with the
# table's entry in the header and the header's checksum set to zero.
function Get-UnsignedProgram([byte[]]$bytes) {
    $pe = [System.BitConverter]::ToInt32($bytes, 0x3C)
    if ($pe -lt 0 -or $pe + 24 -gt $bytes.Length -or
        [System.Text.Encoding]::ASCII.GetString($bytes, $pe, 4) -ne "PE`0`0") {
        throw 'not a Windows program (no PE header)'
    }
    $optional = $pe + 24
    $magic = [System.BitConverter]::ToUInt16($bytes, $optional)
    switch ($magic) {
        0x10B { $count = $optional + 92; $directories = $optional + 96 }
        0x20B { $count = $optional + 108; $directories = $optional + 112 }
        default { throw ('unknown optional header (magic 0x{0:X})' -f $magic) }
    }
    $copy = $bytes
    if ([System.BitConverter]::ToUInt32($bytes, $count) -ge 5) {
        # Data directory 4, the certificate table: a file offset and a size.
        $security = $directories + 4 * 8
        $offset = [System.BitConverter]::ToUInt32($bytes, $security)
        $size = [System.BitConverter]::ToUInt32($bytes, $security + 4)
        if ($size -ne 0) {
            if ([uint64]$offset + $size -ne $bytes.Length) {
                throw 'the signature is not at the end of the file'
            }
            $copy = New-Object byte[] $offset
            [System.Array]::Copy($bytes, $copy, $offset)
        } else {
            $copy = [byte[]]$bytes.Clone()
        }
        for ($i = 0; $i -lt 8; $i++) { $copy[$security + $i] = 0 }
    } else {
        $copy = [byte[]]$bytes.Clone()
    }
    for ($i = 0; $i -lt 4; $i++) { $copy[$optional + 64 + $i] = 0 }
    return , $copy
}

# A script without its signature block, and without the line breaks before it.
function Get-UnsignedScript([byte[]]$bytes) {
    # Latin-1 maps each byte to one character, so positions are byte offsets.
    $text = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
    $end = $text.LastIndexOf('# SIG # Begin signature block', [System.StringComparison]::Ordinal)
    if ($end -lt 0) { $end = $bytes.Length }
    while ($end -gt 0 -and ($bytes[$end - 1] -eq 10 -or $bytes[$end - 1] -eq 13)) { $end-- }
    $copy = New-Object byte[] $end
    [System.Array]::Copy($bytes, $copy, $end)
    return , $copy
}

function Get-Comparable([string]$path) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    switch ([System.IO.Path]::GetExtension($path).ToLowerInvariant()) {
        '.exe' { return , (Get-UnsignedProgram $bytes) }
        '.ps1' { return , (Get-UnsignedScript $bytes) }
        default { return , $bytes }
    }
}

function Test-SameBytes([byte[]]$a, [byte[]]$b) {
    if ($a.Length -ne $b.Length) { return $false }
    $hash = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [System.BitConverter]::ToString($hash.ComputeHash($a)) -eq
            [System.BitConverter]::ToString($hash.ComputeHash($b))
    } finally {
        $hash.Dispose()
    }
}

$expanded = New-Object System.Collections.ArrayList
try {
    $left = Open-Package $Reference $expanded
    $right = Open-Package $Candidate $expanded
    $leftFiles = @(Get-RelativeFiles $left)
    $rightFiles = @(Get-RelativeFiles $right)
    $differences = New-Object System.Collections.Generic.List[string]
    foreach ($file in $leftFiles) {
        if ($rightFiles -notcontains $file) { $differences.Add("only in the reference: $file") }
    }
    foreach ($file in $rightFiles) {
        if ($leftFiles -notcontains $file) { $differences.Add("only in the candidate: $file") }
    }
    $compared = 0
    foreach ($file in $leftFiles) {
        if ($rightFiles -notcontains $file) { continue }
        $native = $file.Replace('/', '\')
        try {
            $a = Get-Comparable (Join-Path $left $native)
            $b = Get-Comparable (Join-Path $right $native)
        } catch {
            $differences.Add("${file}: $($_.Exception.Message)")
            continue
        }
        if (-not (Test-SameBytes $a $b)) { $differences.Add("differs: $file") }
        $compared++
    }
    if ($differences.Count -gt 0) {
        $differences | ForEach-Object { Write-Host $_ }
        Write-Host "the packages differ ($($differences.Count) of $($leftFiles.Count + $rightFiles.Count - $compared) files)"
        exit 1
    }
    Write-Host "the packages hold the same $compared files (signatures left out)"
    exit 0
} finally {
    foreach ($dir in $expanded) {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
}
