#Requires -Version 5.1
<#
.SYNOPSIS
Builds the Windows package of ZeroPass: the programs, the installer and the
uninstaller, in a directory and a .zip (ADR-0008).

.DESCRIPTION
Builds the shipped programs in release mode, with the features they ship with
(never the test-only `probe` feature of zp-sandbox), and checks that.

The build is reproducible (ADR-0015): built again from the same commit, with
the same tools, the files come out the same byte for byte (before signing).
The script sets the compiler's flags itself, in place of the caller's
RUSTFLAGS. Beside the .zip it writes <package>.buildinfo.txt: the commit, the
tools and the SHA-256 of every file before signing.
scripts\compare-packages.ps1 compares two packages, leaving out signatures;
scripts\check-reproducible.ps1 builds twice and compares.

Signs the programs and the scripts with Authenticode when a certificate is
given (ADR-0015 says how releases are signed):

  -CertificateThumbprint, or ZEROPASS_SIGN_CERT_THUMBPRINT: the SHA-1
  thumbprint of a code-signing certificate in the current user's or the
  machine's certificate store, with its private key.
  -TimestampUrl, or ZEROPASS_SIGN_TIMESTAMP_URL: an RFC 3161 time-stamping
  service, so that signatures stay valid after the certificate expires.

Without a certificate the package is unsigned, and says so.

.PARAMETER OutDir
Where the package goes. Default: target\package.
#>
[CmdletBinding()]
param(
    [string]$OutDir = 'target\package',
    [string]$CertificateThumbprint = $env:ZEROPASS_SIGN_CERT_THUMBPRINT,
    [string]$TimestampUrl = $env:ZEROPASS_SIGN_TIMESTAMP_URL
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
# The programs that ship, by executable name, and the Cargo package of each.
$Programs = [ordered]@{
    'zp-cli'       = 'zp-cli'
    'zp-vaultd'    = 'zp-vaultd'
    'zp-syncd'     = 'zp-syncd'
    'zp-keyagent'  = 'zp-keyagent'
    'zp-autostart' = 'zp-autostart'
    'zp-nmh'       = 'zp-nmh'
    'zp-broker'    = 'zp-broker'
    'zp-update'    = 'zp-update'
    'zeropass'     = 'zeropass-desktop'
}

function Invoke-Checked([string]$program, [string[]]$arguments) {
    & $program @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$program $($arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

# The first line a program prints about its version, or 'unknown'.
function Get-Version([string]$program, [string[]]$arguments) {
    try {
        $line = @(& $program @arguments 2>$null)[0]
        if ($line) { return "$line".Trim() }
    } catch {
    }
    return 'unknown'
}

# The Microsoft C/C++ build tools and the Windows SDK that Rust links with (the
# newest installed, as Rust and the cc crate pick them).
function Get-MsvcVersions {
    try {
        return Find-MsvcVersions
    } catch {
        return "unknown ($($_.Exception.Message))"
    }
}

function Find-MsvcVersions {
    $tools = 'unknown'
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -format json | ConvertFrom-Json
        if ($vs) {
            $vs = @($vs)[0]
            $default = Join-Path $vs.installationPath 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt'
            if (Test-Path -LiteralPath $default) {
                $tools = "$((Get-Content -LiteralPath $default -TotalCount 1).Trim()) ($($vs.displayName) $($vs.catalog.productDisplayVersion))"
            }
        }
    }
    $sdk = 'unknown'
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Lib'
    if (Test-Path -LiteralPath $kits) {
        $newest = Get-ChildItem -LiteralPath $kits -Directory |
            Where-Object { $_.Name -as [version] -and (Test-Path -LiteralPath (Join-Path $_.FullName 'um\x64\kernel32.lib')) } |
            Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
        if ($newest) { $sdk = $newest.Name }
    }
    return "C/C++ build tools $tools, Windows SDK $sdk"
}

$metadata = & cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$targetDir = $metadata.target_directory

# Reproducible programs (ADR-0015). The linker writes no time stamp and no
# random identifier (/Brepro): it derives them from the contents. The places
# of the sources (the registry and git checkouts in the Cargo home, this
# checkout, the target directory, where build scripts write code) are replaced
# by fixed names in what the compiler records (the locations panics report).
# These flags replace the caller's RUSTFLAGS, so that every build of a version
# uses the same ones.
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$flags = @(
    '-C', 'link-arg=/Brepro',
    "--remap-path-prefix=$([System.IO.Path]::GetFullPath($cargoHome))=/cargo",
    "--remap-path-prefix=$root=/zeropass",
    "--remap-path-prefix=$targetDir=/target"
)
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f
Remove-Item -LiteralPath Env:RUSTFLAGS -ErrorAction SilentlyContinue

# 1. Build what ships. First the desktop application's user interface, which
#    the application embeds when it is compiled: without it, the build would
#    embed the placeholder page that says it was not built.
$ui = Join-Path $root 'apps\desktop'
Push-Location -LiteralPath $ui
try {
    Invoke-Checked 'npm' @('ci', '--no-audit', '--no-fund')
    Invoke-Checked 'npm' @('run', 'build')
} finally {
    Pop-Location
}
$page = Get-Content -LiteralPath (Join-Path $ui 'dist\index.html') -Raw
if ($page -match 'zeropass-ui-not-built') {
    throw 'apps\desktop\dist holds the placeholder page, not the user interface'
}
# The browser extension, for the user to add to the browser from the
# installation (it is not distributed through the browsers' stores yet).
$extension = Join-Path $root 'apps\extension'
Push-Location -LiteralPath $extension
try {
    Invoke-Checked 'npm' @('ci', '--no-audit', '--no-fund')
    Invoke-Checked 'npm' @('run', 'build')
    Invoke-Checked 'npm' @('run', 'build:firefox')
} finally {
    Pop-Location
}
$packages = @($Programs.Values | ForEach-Object { '-p', $_ })
Invoke-Checked 'cargo' (@('build', '--release', '--locked') + $packages)

# The memory probe exists for the tests only; it must not be in a program.
$features = & cargo tree --locked --edges normal,features --target x86_64-pc-windows-msvc @packages
if ($LASTEXITCODE -ne 0) { throw 'cargo tree failed' }
if ($features -match 'zp-sandbox feature "probe"') {
    throw 'a shipped program was built with the test-only "probe" feature of zp-sandbox'
}

$version = ($metadata.packages | Where-Object { $_.name -eq 'zp-cli' }).version
$name = "ZeroPass-$version-windows-x64"
$stage = Join-Path $OutDir $name
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

# 2. Gather.
foreach ($program in $Programs.Keys) {
    Copy-Item -LiteralPath (Join-Path $targetDir "release\$program.exe") -Destination $stage
}
foreach ($file in 'install.ps1', 'uninstall.ps1', 'README.txt') {
    Copy-Item -LiteralPath (Join-Path 'packaging\windows' $file) -Destination $stage
}
Copy-Item -LiteralPath 'LICENSE' -Destination $stage
$extensionStage = Join-Path $stage 'browser-extension'
New-Item -ItemType Directory -Force -Path $extensionStage | Out-Null
Copy-Item -LiteralPath (Join-Path $extension '.output\chrome-mv3') -Destination (Join-Path $extensionStage 'chrome') -Recurse
Copy-Item -LiteralPath (Join-Path $extension '.output\firefox-mv2') -Destination (Join-Path $extensionStage 'firefox') -Recurse
Set-Content -LiteralPath (Join-Path $stage 'VERSION') -Value $version -Encoding ascii

# What was built, from what and with what, and the files before signing: to
# build the same package again and compare (ADR-0015).
$source = 'unknown (not a git checkout)'
try {
    $commit = & git rev-parse HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $commit) {
        $source = "commit $commit"
        if (& git status --porcelain --untracked-files=no 2>$null) {
            $source += ', with changes that are not committed'
        }
    }
} catch {
}
$prefix = (Resolve-Path -LiteralPath $stage).Path.TrimEnd('\') + '\'
$relatives = [string[]]@(Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {
        $_.FullName.Substring($prefix.Length).Replace('\', '/')
    })
[System.Array]::Sort($relatives, [System.StringComparer]::Ordinal)
$hashes = foreach ($relative in $relatives) {
    $hash = (Get-FileHash -LiteralPath (Join-Path $stage $relative.Replace('/', '\')) -Algorithm SHA256).Hash
    "$($hash.ToLowerInvariant())  $relative"
}
$buildInfo = @(
    "ZeroPass $version, windows-x64"
    "source: $source"
    "rustc: $(Get-Version 'rustc' @('-V'))"
    "cargo: $(Get-Version 'cargo' @('-V'))"
    "msvc: $(Get-MsvcVersions)"
    "node: $(Get-Version 'node' @('-v')), npm $(Get-Version 'npm' @('-v'))"
    'rust flags: -C link-arg=/Brepro, and the paths of the Cargo home, the checkout and the target directory replaced by /cargo, /zeropass and /target'
    ''
    'files before signing (SHA-256):'
) + $hashes
# 3. Sign, if a certificate was given.
$certificate = $null
if ($CertificateThumbprint) {
    $certificates = @(Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My |
        Where-Object { $_.Thumbprint -eq $CertificateThumbprint -and $_.HasPrivateKey })
    if ($certificates.Count -eq 0) {
        throw "no certificate with thumbprint $CertificateThumbprint and its private key"
    }
    $certificate = $certificates[0]
}
function Set-Signature([System.IO.FileInfo[]]$files) {
    foreach ($file in $files) {
        $arguments = @{ FilePath = $file.FullName; Certificate = $certificate; HashAlgorithm = 'SHA256' }
        if ($TimestampUrl) { $arguments.TimestampServer = $TimestampUrl }
        $signed = Set-AuthenticodeSignature @arguments
        if (-not $signed.SignerCertificate -or $signed.SignerCertificate.Thumbprint -ne $CertificateThumbprint) {
            throw "signing $($file.Name) failed: $($signed.StatusMessage)"
        }
        if ($signed.Status -ne 'Valid') {
            # Signed, but this machine does not trust the certificate (a test
            # certificate, say). The installer will treat it as unsigned.
            Write-Warning "$($file.Name): $($signed.StatusMessage)"
        }
    }
}
if ($certificate) {
    $files = @(Get-ChildItem -LiteralPath $stage -File | Where-Object { $_.Extension -in '.exe', '.ps1' })
    Set-Signature $files
    if (-not $TimestampUrl) {
        Write-Warning 'signed without a time stamp: the signatures end with the certificate'
    }
    Write-Host "signed $($files.Count) files with $($certificate.Subject)"
} else {
    Write-Warning 'no certificate given: the package is NOT signed'
}

# 4. The setup (docs/spec/update.md, section 3): zp-setup, built with the same flags,
#    carrying the package as it is now (signed, if it was). Unpacked, it must
#    give back the package's files and nothing else.
$out = (Resolve-Path -LiteralPath $OutDir).Path
$env:ZEROPASS_SETUP_PACKAGE = (Resolve-Path -LiteralPath $stage).Path
try {
    Invoke-Checked 'cargo' @('build', '--release', '--locked', '-p', 'zp-setup')
} finally {
    Remove-Item -LiteralPath Env:ZEROPASS_SETUP_PACKAGE -ErrorAction SilentlyContinue
}
$setupName = "$name-setup.exe"
$setup = Join-Path $out $setupName
Copy-Item -LiteralPath (Join-Path $targetDir 'release\zp-setup.exe') -Destination $setup -Force
$unpacked = Join-Path ([System.IO.Path]::GetTempPath()) ('zeropass-setup-' + [guid]::NewGuid())
try {
    $process = Start-Process -FilePath $setup -ArgumentList '--extract', "`"$unpacked`"" -NoNewWindow -PassThru
    $null = $process.Handle
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) {
        throw "the setup could not unpack its package (exit code $($process.ExitCode))"
    }
    & (Join-Path $PSScriptRoot 'compare-packages.ps1') -Reference $stage -Candidate $unpacked
    if ($LASTEXITCODE -ne 0) { throw 'the setup does not hold the package' }
} finally {
    Remove-Item -LiteralPath $unpacked -Recurse -Force -ErrorAction SilentlyContinue
}
$setupHash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
$buildInfo += @('', 'the setup before signing (SHA-256):', "$setupHash  $setupName")
Set-Content -LiteralPath (Join-Path $out "$name.buildinfo.txt") -Value $buildInfo -Encoding ascii
if ($certificate) {
    Set-Signature @(Get-Item -LiteralPath $setup)
    $setupHash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
}

# 5. Pack.
$zip = Join-Path $out "$name.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath "$zip.sha256" -Value "$hash  $name.zip" -Encoding ascii

# 6. The one-line installation (docs/spec/update.md, section 4): the template, with
#    this version, the setup's name and its SHA-256.
$template = [System.IO.File]::ReadAllText((Join-Path $root 'packaging\windows\install-zeropass.ps1'))
$oneLine = $template.Replace('{version}', $version).Replace('{setup}', $setupName).Replace('{sha256}', $setupHash)
[System.IO.File]::WriteAllText((Join-Path $out 'install-zeropass.ps1'), $oneLine, (New-Object System.Text.UTF8Encoding $false))

# 7. The update information (docs/spec/update.md, section 5): what zp-update
#    reads, once the owner has signed it (section 7). Written line by line, to
#    be the same bytes in every PowerShell.
$updateInfo = @(
    '{'
    '  "format": 1,'
    ('  "version": "{0}",' -f $version)
    '  "windows-x64": {'
    ('    "file": "{0}",' -f $setupName)
    ('    "size": {0},' -f (Get-Item -LiteralPath $setup).Length)
    ('    "sha256": "{0}"' -f $setupHash)
    '  }'
    '}'
    ''
) -join "`n"
$update = Join-Path $out 'update.json'
[System.IO.File]::WriteAllText($update, $updateInfo, (New-Object System.Text.UTF8Encoding $false))

Write-Host "package: $zip"
Write-Host "sha256:  $hash"
Write-Host "setup:   $setup"
Write-Host "sha256:  $setupHash"
Write-Host "update:  $update"
