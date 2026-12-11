#Requires -Version 5.1
<#
.SYNOPSIS
Builds the Windows package twice, from two copies of the committed source at
different paths, and checks that the two packages are the same (ADR-0015).

.DESCRIPTION
The copies are git worktrees of HEAD: changes that are not committed are not
in them. Each builds into its own target directory, from nothing, with
scripts\package-windows.ps1; scripts\compare-packages.ps1 then compares the
two packages file by file, and the two setups and one-line installation
scripts are compared byte for byte. This takes two full release builds.

The two builds run on this machine, with the same tools. That the same tools
on another machine give the same files is what the release workflow checks
(it builds again on a second runner).

.PARAMETER WorkDir
Where the two copies go: a directory that does not exist yet. Default: a new
directory in the temporary directory.

.PARAMETER Keep
Keeps the two copies (and their builds) instead of removing them.
#>
[CmdletBinding()]
param(
    [string]$WorkDir = (Join-Path ([System.IO.Path]::GetTempPath()) ('zeropass-reproducible-' + [guid]::NewGuid().ToString('N').Substring(0, 8))),
    [switch]$Keep
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
if (Test-Path -LiteralPath $WorkDir) { throw "$WorkDir exists already" }
# Different paths, of different lengths.
$copies = @((Join-Path $WorkDir 'a'), (Join-Path $WorkDir 'second-copy\source'))
# Each copy builds into its own target directory.
Remove-Item -LiteralPath Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue

$same = $false
try {
    foreach ($copy in $copies) {
        & git -C $root worktree add --detach $copy HEAD
        if ($LASTEXITCODE -ne 0) { throw "git worktree add $copy failed" }
        Push-Location -LiteralPath $copy
        try {
            & (Join-Path $copy 'scripts\package-windows.ps1')
        } finally {
            Pop-Location
        }
    }
    $packages = foreach ($copy in $copies) {
        $found = @(Get-ChildItem -LiteralPath (Join-Path $copy 'target\package') -Directory)
        if ($found.Count -ne 1) { throw "expected one package in $copy\target\package" }
        $found[0].FullName
    }
    & (Join-Path $PSScriptRoot 'compare-packages.ps1') -Reference $packages[0] -Candidate $packages[1]
    $same = $LASTEXITCODE -eq 0
    # The setup and the one-line installation script, byte for byte (the
    # builds are not signed).
    foreach ($pattern in '*-setup.exe', 'install-zeropass.ps1', 'update.json') {
        $files = @(foreach ($copy in $copies) {
                $found = @(Get-ChildItem -LiteralPath (Join-Path $copy 'target\package') -File -Filter $pattern)
                if ($found.Count -ne 1) { throw "expected one $pattern in $copy\target\package" }
                $found[0].FullName
            })
        $hashes = @($files | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash })
        if ($hashes[0] -ne $hashes[1]) {
            Write-Host "differs: $(Split-Path -Leaf $files[0])"
            $same = $false
        } else {
            Write-Host "the same: $(Split-Path -Leaf $files[0])"
        }
    }
} finally {
    if ($Keep) {
        Write-Host "kept the copies in $WorkDir (remove them with git worktree remove --force)"
    } else {
        foreach ($copy in $copies) {
            if (Test-Path -LiteralPath $copy) { & git -C $root worktree remove --force $copy }
        }
        & git -C $root worktree prune
        if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force }
    }
}
if (-not $same) {
    Write-Host 'the two builds differ: the build is not reproducible'
    exit 1
}
Write-Host 'the two builds are the same'
