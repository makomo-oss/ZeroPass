<#
.SYNOPSIS
Signs the update information of a drafted release with the owner's key
(docs/spec/update.md, section 7).

.DESCRIPTION
For the owner of the project, on their own computer, between the release
workflow drafting a release and the owner publishing it (docs/release.md,
section 4). It

1. downloads update.json and SHA256SUMS from the draft,
2. shows update.json and checks it: it is the file that SHA256SUMS lists, and
   it names this version's setup with the setup's SHA-256 in SHA256SUMS and
   the setup's size in the draft,
3. asks, then signs it with minisign, which asks for the key's password; the
   trusted comment is "ZeroPass <version>",
4. checks the signature with the public key of the tagged commit
   (bins/zp-update/src/keys.rs), or the one given: the key that the
   versions which will check this release hold,
5. adds update.json.minisig to the draft.

It needs git, the GitHub CLI (signed in, with the right to change the
repository's releases) and minisign (winget install jedisct1.minisign). The
secret key never leaves this computer.

.PARAMETER Tag
The tag of the drafted release: v<version>.

.PARAMETER SecretKey
The minisign secret key: by default %USERPROFILE%\.minisign\minisign.key.

.PARAMETER PublicKey
The public key to check the signature with (the second line of
minisign.pub). By default the one in bins/zp-update/src/keys.rs of the tagged
commit. The release that brings a new key is signed with the old one, which
the installed versions hold (ADR-0016): give the old public key here.

.PARAMETER Replace
Replaces an update.json.minisig that the draft already has.

.EXAMPLE
.\scripts\sign-update.ps1 -Tag v0.1.0-beta.1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Tag,
    [string]$SecretKey = (Join-Path $env:USERPROFILE '.minisign\minisign.key'),
    [string]$PublicKey,
    [switch]$Replace
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Repository = 'makomo-oss/ZeroPass'
$root = Split-Path -Parent $PSScriptRoot

function Invoke-Tool([string]$tool, [string[]]$arguments) {
    & $tool @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$tool $($arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

if ($Tag -notmatch '^v(\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?)$') {
    throw "$Tag is not the tag of a release: v<version>, for example v0.1.0-beta.1"
}
$version = $Matches[1]
foreach ($tool in 'git', 'gh', 'minisign') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "$tool is missing (docs/release.md, section 1)"
    }
}
if (-not (Test-Path -LiteralPath $SecretKey -PathType Leaf)) {
    throw "there is no secret key at $SecretKey (docs/release.md, section 1)"
}

# The public key that the versions which will check this release hold.
if ($PublicKey) {
    if ($PublicKey -cnotmatch '^RW[A-Za-z0-9+/]{54}$') {
        throw 'the public key is not a minisign public key (the second line of minisign.pub)'
    }
} else {
    $keys = @(& git -C $root show "${Tag}:bins/zp-update/src/keys.rs")
    if ($LASTEXITCODE -ne 0) {
        throw "git does not know $Tag here: fetch the tags (git fetch --tags) and try again"
    }
    $found = [regex]::Match(($keys -join "`n"), 'PUBLIC_KEY: Option<&str> =\s*Some\(\s*"(RW[A-Za-z0-9+/]{54})"\s*\)')
    if (-not $found.Success) {
        throw "$Tag holds no public key in bins/zp-update/src/keys.rs: its zp-update cannot check a signature"
    }
    $PublicKey = $found.Groups[1].Value
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('ZeroPass-sign-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    # 1. The draft's files.
    Invoke-Tool 'gh' @('release', 'download', $Tag, '--repo', $Repository, '--dir', $work, '--pattern', 'update.json', '--pattern', 'SHA256SUMS')
    $info = Join-Path $work 'update.json'
    $sums = Join-Path $work 'SHA256SUMS'
    foreach ($file in $info, $sums) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "the release $Tag has no $(Split-Path -Leaf $file)"
        }
    }
    $release = (@(& gh release view $Tag --repo $Repository --json 'isDraft,assets') -join "`n") | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "gh cannot show the release $Tag" }

    # 2. Show it, and check it.
    $text = [System.IO.File]::ReadAllText($info)
    Write-Host "update.json of the release ${Tag}:"
    Write-Host $text
    $listed = @{}
    foreach ($line in Get-Content -LiteralPath $sums) {
        if ($line -match '^([0-9a-f]{64}) [ *](.+)$') { $listed[$Matches[2]] = $Matches[1] }
    }
    $hash = (Get-FileHash -LiteralPath $info -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $listed.ContainsKey('update.json') -or $listed['update.json'] -ne $hash) {
        throw 'update.json is not the file that SHA256SUMS lists'
    }
    $update = $text | ConvertFrom-Json
    $setup = "ZeroPass-$version-windows-x64-setup.exe"
    if ($update.format -ne 1 -or $update.version -cne $version) {
        throw "update.json does not describe ZeroPass $version"
    }
    $named = $update.'windows-x64'
    if ($named.file -cne $setup) {
        throw "update.json does not name $setup"
    }
    if (-not $listed.ContainsKey($setup) -or $named.sha256 -cne $listed[$setup]) {
        throw "update.json does not give $setup the SHA-256 that SHA256SUMS lists"
    }
    $asset = @($release.assets | Where-Object { $_.name -ceq $setup })
    if ($asset.Count -ne 1 -or $asset[0].size -ne $named.size) {
        throw "update.json does not give $setup its size in the release"
    }
    Write-Host "It names the setup of ZeroPass $version, as SHA256SUMS and the release do."
    if (-not $release.isDraft) {
        Write-Warning "the release $Tag is already published: ZeroPass checks its update information from the moment the signature is added"
    }

    # 3. Sign.
    $answer = Read-Host "Sign this update information with the key in $($SecretKey) (yes/no)"
    if ($answer -ne 'yes') {
        Write-Host 'Not signed.'
        return
    }
    $signature = Join-Path $work 'update.json.minisig'
    Invoke-Tool 'minisign' @('-S', '-s', $SecretKey, '-m', $info, '-x', $signature, '-t', "ZeroPass $version")

    # 4. Check it as zp-update will: that key, the current form only.
    Invoke-Tool 'minisign' @('-V', '-H', '-P', $PublicKey, '-m', $info, '-x', $signature)
    $lines = @(Get-Content -LiteralPath $signature)
    if ($lines.Count -lt 4 -or $lines[2] -cne "trusted comment: ZeroPass $version") {
        throw 'the signature does not carry the trusted comment "ZeroPass <version>"'
    }

    # 5. Add it to the release.
    $upload = @('release', 'upload', $Tag, $signature, '--repo', $Repository)
    if ($Replace) { $upload += '--clobber' }
    Invoke-Tool 'gh' $upload
    Write-Host "Signed: the release $Tag has update.json.minisig." -ForegroundColor Green
    if ($release.isDraft) {
        Write-Host 'Publish the release when the rest is ready (docs/release.md, section 4).'
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
