# ZeroPass {version} for Windows: downloads the setup of this release, checks
# it and runs it (docs/spec/update.md, section 4). In PowerShell:
#
#   irm https://github.com/makomo-oss/ZeroPass/releases/latest/download/install-zeropass.ps1 | iex
#
# This file is the template: scripts\package-windows.ps1 writes the version,
# the setup's name and its SHA-256 into the copy that a release carries.
#
# It runs inside your PowerShell, so it never ends it (no exit), and it keeps
# its settings to itself (one script block).
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $version = '{version}'
    $setup = '{setup}'
    $sha256 = '{sha256}'
    $repository = 'makomo-oss/ZeroPass'

    # Runs a program without showing what it prints; its exit code.
    function Get-ExitCode([string]$program, [string[]]$arguments) {
        # Windows PowerShell turns what a program prints on its standard
        # error into errors, which would stop this script.
        $ErrorActionPreference = 'Continue'
        & $program @arguments *> $null
        return $LASTEXITCODE
    }

    if ($sha256 -notmatch '^[0-9a-f]{64}$') {
        Write-Host 'This is the template of the installation script, not the script of a release.' -ForegroundColor Red
        return
    }
    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
        Write-Host 'ZeroPass for Windows needs 64-bit Windows.' -ForegroundColor Red
        return
    }

    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('ZeroPass-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $file = Join-Path $dir $setup
        $url = "https://github.com/$repository/releases/download/v$version/$setup"
        Write-Host "Downloading ZeroPass $version from $url"
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            # Windows PowerShell does not always offer TLS 1.2, which GitHub
            # needs.
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        Invoke-WebRequest -Uri $url -OutFile $file -UseBasicParsing
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $sha256) {
            throw "the download is not the setup of ZeroPass $version (its SHA-256 is $actual, not $sha256)"
        }
        Write-Host "The setup is the one this release names (SHA-256 $sha256)."

        # Where it was built: with the GitHub CLI, if it is installed and
        # signed in (docs/user/security.md).
        $gh = Get-Command -Name 'gh' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($gh) {
            $signedIn = (Get-ExitCode $gh.Source @('auth', 'status')) -eq 0
            $supported = (Get-ExitCode $gh.Source @('attestation', 'verify', '--help')) -eq 0
            if ($signedIn -and $supported) {
                Write-Host 'Checking that this repository built the setup (gh attestation verify)'
                & $gh.Source attestation verify $file --repo $repository
                if ($LASTEXITCODE -ne 0) {
                    throw "GitHub could not confirm that $repository built the setup"
                }
            } else {
                Write-Host 'The GitHub CLI cannot check where the setup was built here (sign in with gh auth login, or update it): skipping that check.'
            }
        }

        Write-Host 'Installing. Windows asks for administrator rights.'
        $process = Start-Process -FilePath $file -ArgumentList '--quiet' -PassThru
        $null = $process.Handle
        $process.WaitForExit()
        switch ($process.ExitCode) {
            0 {
                Write-Host "ZeroPass $version is installed. Open ZeroPass from the Start menu to create your vault." -ForegroundColor Green
            }
            2 {
                Write-Host 'ZeroPass was not installed: Windows did not get administrator rights.' -ForegroundColor Yellow
            }
            default {
                Write-Host "ZeroPass was not installed (the setup ended with $($process.ExitCode))." -ForegroundColor Red
                $log = Join-Path $env:ProgramFiles 'ZeroPass Setup\setup.log'
                if (Test-Path -LiteralPath $log) {
                    Write-Host "What the setup wrote ($log):"
                    Get-Content -LiteralPath $log | Write-Host
                }
            }
        }
    } catch {
        Write-Host "ZeroPass was not installed: $_" -ForegroundColor Red
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
