#Requires -Version 7
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Installs the Windows package on this (clean) machine, uses it, installs it
again with the release's one-line installation and setup, and removes it
(P3-07, P8-07). CI runs it on a fresh runner; it needs administrator rights,
like the installer.

.PARAMETER Package
The package directory made by scripts\package-windows.ps1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$destination = Join-Path $env:ProgramFiles 'ZeroPass'
$cli = Join-Path $destination 'zp-cli.exe'
$vault = Join-Path $env:LOCALAPPDATA 'ZeroPass\Vault\vault.zpvault'
$password = 'correct horse battery staple'
$totpUri = 'otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example'

function Assert([bool]$condition, [string]$message) {
    if (-not $condition) { throw "FAILED: $message" }
    Write-Host "ok: $message"
}

# Runs the installed client; each element of $Answers answers one prompt.
function Invoke-Cli([string[]]$Arguments, [string[]]$Answers = @()) {
    $output = $Answers | & $cli @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "zp-cli $($Arguments -join ' ') failed: $($output -join "`n")"
    }
    return ($output -join "`n")
}

function Wait-Until([scriptblock]$condition, [string]$what) {
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (& $condition)) {
        if ((Get-Date) -gt $deadline) { throw "FAILED: $what (gave up after 30 s)" }
        Start-Sleep -Milliseconds 250
    }
    Write-Host "ok: $what"
}

Assert (-not (Test-Path $destination)) 'nothing is installed yet'
Assert (-not (Test-Path $vault)) 'this user has no vault yet'
$environmentKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
function Get-RawPath {
    $key = Get-Item -LiteralPath $environmentKey
    return @{
        Value = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        Kind  = $key.GetValueKind('Path')
    }
}
$pathBefore = Get-RawPath
$syncdPath = Join-Path $destination 'zp-syncd.exe'
function Get-SyncDaemonRules {
    return @(Get-NetFirewallApplicationFilter |
        Where-Object { $_.Program -and [Environment]::ExpandEnvironmentVariables($_.Program) -ieq $syncdPath } |
        Get-NetFirewallRule)
}
# What Windows leaves when it asked whether the program may listen and an
# administrator said yes: public networks, connections from anywhere.
New-NetFirewallRule -DisplayName 'zp-syncd' -Direction Inbound -Action Allow -Profile Public `
    -Protocol TCP -Program $syncdPath | Out-Null

# 1. Install, from the package as Explorer extracts it from a downloaded zip:
#    every file carries the mark of the web. (Not install.ps1, which this
#    script runs itself: the user runs it with -ExecutionPolicy Bypass.)
Get-ChildItem -LiteralPath $Package -Recurse -File | Where-Object Name -ne 'install.ps1' | ForEach-Object {
    Set-Content -LiteralPath $_.FullName -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
}
& (Join-Path $Package 'install.ps1')
$marked = @(Get-ChildItem -LiteralPath $destination -Recurse -File | Where-Object {
    Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
})
Assert ($marked.Count -eq 0) 'the installed files do not carry the mark of the web'
foreach ($name in 'zeropass.exe', 'zp-cli.exe', 'zp-vaultd.exe', 'zp-syncd.exe', 'zp-keyagent.exe', 'zp-autostart.exe', 'zp-nmh.exe', 'zp-broker.exe', 'zp-update.exe', 'uninstall.ps1') {
    Assert (Test-Path (Join-Path $destination $name)) "$name is installed"
}
$run = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').ZeroPass
Assert ($run -eq ('"{0}"' -f (Join-Path $destination 'zp-autostart.exe'))) 'ZeroPass starts at logon'
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
Assert ($machinePath -split ';' -contains $destination) 'the PATH holds the installation'
$pathInstalled = Get-RawPath
Assert ($pathInstalled.Kind -eq $pathBefore.Kind) "the PATH is still of kind $($pathBefore.Kind)"
Assert ($pathInstalled.Value -eq ($pathBefore.Value + ';' + $destination)) 'the rest of the PATH is as it was, unexpanded'
$rule = @(Get-SyncDaemonRules)
Assert ($rule.Count -eq 1 -and $rule[0].Group -eq 'ZeroPass') 'the sync daemon has exactly one firewall rule, the installer''s'
Assert ($rule[0].Direction -eq 'Inbound' -and $rule[0].Action -eq 'Allow' -and $rule[0].Profile -eq 'Any') 'it may accept connections on any kind of network'
Assert ((($rule[0] | Get-NetFirewallAddressFilter).RemoteAddress) -eq 'LocalSubnet') 'but only from the local subnet'
$entry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZeroPass'
Assert ($entry.InstallLocation -eq $destination) 'ZeroPass is listed in Installed apps'
$extensionManifest = Get-Content -LiteralPath (Join-Path $destination 'browser-extension\chrome\manifest.json') -Raw | ConvertFrom-Json
Assert ($extensionManifest.key -and $extensionManifest.permissions -contains 'nativeMessaging') 'the browser extension is installed, with its fixed identifier'
Assert (Test-Path (Join-Path $destination 'browser-extension\firefox\manifest.json')) 'the Firefox extension is installed'
$nativeHostKeys = @(
    'HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\io.github.makomo_oss.zeropass',
    'HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\io.github.makomo_oss.zeropass',
    'HKLM:\SOFTWARE\Chromium\NativeMessagingHosts\io.github.makomo_oss.zeropass',
    'HKLM:\SOFTWARE\Mozilla\NativeMessagingHosts\io.github.makomo_oss.zeropass')
foreach ($key in $nativeHostKeys) {
    $manifestPath = (Get-Item -Path $key).GetValue('')
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    Assert ($manifest.path -eq (Join-Path $destination 'zp-nmh.exe') -and $manifest.type -eq 'stdio') "the extension bridge is registered ($key)"
    # The browsers want a list, even of one: read it as one, whatever
    # PowerShell makes of a single element.
    $raw = Get-Content -LiteralPath $manifestPath -Raw
    Assert ($raw -match '"allowed_(origins|extensions)":\s*\[') "the manifest lists the allowed extensions ($key)"
    $allowed = @(if ($key -like '*Mozilla*') { $manifest.allowed_extensions } else { $manifest.allowed_origins })
    Assert ($allowed.Count -eq 1 -and ($allowed[0] -eq 'chrome-extension://gehobienihkbhglhnibeobdkgeinamdn/' -or $allowed[0] -eq 'zeropass@makomo-oss.github.io')) 'it serves the ZeroPass extension only'
}
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\ZeroPass.lnk'
Assert ((New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath -eq (Join-Path $destination 'zeropass.exe')) 'the desktop application is in the Start menu'
$acl = Get-Acl $destination
Assert (-not ($acl.Access | Where-Object {
    $_.IdentityReference -match '(^|[\\])Users$|Authenticated Users|Everyone' -and
    $_.FileSystemRights.ToString() -match 'Write|Modify|FullControl'
})) 'users cannot change the installed programs'

# 2. A logon without a vault starts nothing.
& (Join-Path $destination 'zp-autostart.exe')
Start-Sleep -Seconds 2
Assert ((Invoke-Cli @('daemon', 'status')) -match 'the vault daemon is not running') 'without a vault, nothing was started at logon'

# 3. Create a vault in the default place and use every domain. The software
#    key store stands in for Windows Hello, which a CI runner does not have.
$created = Invoke-Cli @('--insecure-software-keystore', 'init') @($password, $password)
Assert ($created -match 'totp:\s+available') "the vault was created ($vault)"
Assert (Test-Path $vault) 'the vault is in the default place'
$added = Invoke-Cli @('--insecure-software-keystore', 'add', 'totp') @($totpUri)
Assert ($added -match 'added ([0-9a-f]{32})') 'a TOTP entry was added'
$id = $Matches[1]
$code = Invoke-Cli @('--insecure-software-keystore', 'totp', $id)
Assert ($code -match '(^|\s)\d{6}(\s|$)') 'a TOTP code comes from the worker started from Program Files'
$status = Invoke-Cli @('daemon', 'status')
Assert ($status -match 'sandbox: yes') 'the vault daemon runs in its sandbox'
Invoke-Cli @('daemon', 'stop') | Out-Null

# 4. A logon with a vault starts both daemons, without a console.
& (Join-Path $destination 'zp-autostart.exe')
Wait-Until { (Invoke-Cli @('daemon', 'status')) -match 'the vault daemon is running' } 'the vault daemon was started at logon'
Wait-Until { (Invoke-Cli @('daemon', 'status')) -match 'the sync daemon is running' } 'the sync daemon was started at logon'
$status = Invoke-Cli @('daemon', 'status')
Assert ($status -match 'sandbox: yes') 'the daemon started at logon runs in its sandbox'
$unlocked = Invoke-Cli @('unlock', 'password') @($password)
Assert ($unlocked -match 'unlocked') 'the vault opens'

# 4b. The installed desktop application starts, reaches the daemon and draws
#     its first screen (P4-01). It reports how long that took, and ends.
$startup = Join-Path $env:TEMP 'zeropass-startup.txt'
Remove-Item -LiteralPath $startup -ErrorAction SilentlyContinue
$app = Start-Process -FilePath (Join-Path $destination 'zeropass.exe') -PassThru `
    -ArgumentList @('--startup-time', "`"$startup`"")
if (-not $app.WaitForExit(60000)) {
    $app.Kill()
    throw 'FAILED: the desktop application did not draw its first screen within 60 s'
}
Assert ((Test-Path $startup) -and ((Get-Content -LiteralPath $startup -Raw) -match '^\d+')) "the desktop application started and drew its first screen ($((Get-Content -LiteralPath $startup -Raw).Trim()) ms on this runner)"

# 4c. The update checks (docs/spec/update.md, section 6): zp-update runs from
#     the installation, hardens itself without a warning and keeps its
#     settings per user. It is not asked to check: CI does not ask GitHub.
$updater = Join-Path $destination 'zp-update.exe'
$updaterErrors = Join-Path $env:TEMP 'zp-update-errors.txt'
$shown = & $updater settings --json 2> $updaterErrors
Assert ($LASTEXITCODE -eq 0 -and ($shown | ConvertFrom-Json).automatic -eq $true) 'zp-update runs from the installation, with the update checks on'
Assert ((Get-Item -LiteralPath $updaterErrors).Length -eq 0) "it hardens itself without a warning $(Get-Content -LiteralPath $updaterErrors -Raw)"
$shown = & $updater settings --automatic off --json
Assert (($shown | ConvertFrom-Json).automatic -eq $false) 'the update checks can be turned off'
$shown = & $updater auto --json
Assert (($shown | ConvertFrom-Json).status -eq 'off') 'then ZeroPass does not check when it opens'
& $updater settings --automatic on | Out-Null

# 5. Installing again over the running programs replaces them. This time with
#    the one-line installation of the release, which downloads the setup (here
#    it is copied) and runs it quietly (docs/spec/update.md, sections 3, 4).
$packageName = Split-Path -Leaf $Package
$setupFile = Join-Path (Split-Path -Parent $Package) "$packageName-setup.exe"
$oneLine = Join-Path (Split-Path -Parent $Package) 'install-zeropass.ps1'
Assert ((Test-Path -LiteralPath $setupFile) -and (Test-Path -LiteralPath $oneLine)) 'the package comes with its setup and its one-line installation'
$script:downloads = @()
function Invoke-WebRequest([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing) {
    $script:downloads += $Uri
    Copy-Item -LiteralPath $setupFile -Destination $OutFile
}
# Without the GitHub CLI's sign-in: the CI build has no attestation to check.
Remove-Item -LiteralPath Env:GH_TOKEN, Env:GITHUB_TOKEN -ErrorAction SilentlyContinue
$version = (Get-Content -LiteralPath (Join-Path $Package 'VERSION') -Raw).Trim()
$updateInfo = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $Package) 'update.json') -Raw | ConvertFrom-Json
$named = $updateInfo.'windows-x64'
Assert ($updateInfo.format -eq 1 -and $updateInfo.version -eq $version -and $named.file -eq "$packageName-setup.exe") 'the update information names the setup of this version'
Assert ($named.size -eq (Get-Item -LiteralPath $setupFile).Length -and $named.sha256 -ceq (Get-FileHash -LiteralPath $setupFile -Algorithm SHA256).Hash.ToLowerInvariant()) 'with its size and SHA-256'
$said = Invoke-Expression (Get-Content -LiteralPath $oneLine -Raw) 6>&1 | Out-String
Write-Host $said
Assert ($script:downloads.Count -eq 1 -and $script:downloads[0] -eq "https://github.com/makomo-oss/ZeroPass/releases/download/v$version/$packageName-setup.exe") 'the one-line installation downloads the setup of its release'
Assert ($said -match "ZeroPass $([regex]::Escape($version)) is installed") 'the setup installed ZeroPass'
Assert (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'ZeroPass Setup'))) 'the setup left nothing behind'
Remove-Item -LiteralPath Function:Invoke-WebRequest
Assert ((Invoke-Cli @('daemon', 'status')) -match 'the vault daemon is not running') 'reinstalling ended the running daemons'
Assert (-not (Get-Process -Name 'zp-vaultd', 'zp-syncd' -ErrorAction SilentlyContinue)) 'no ZeroPass process is left'

# 6. A standard user (not an administrator) uses the installation: the
#    client cannot change the access rights of the programs under Program
#    Files and must start the sandboxed daemon all the same.
$user = 'zpsmoke'
$secret = ConvertTo-SecureString ('Zp!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
New-LocalUser -Name $user -Password $secret -AccountNeverExpires | Out-Null
Add-LocalGroupMember -Group 'Users' -Member $user -ErrorAction SilentlyContinue
$credential = [pscredential]::new("$env:COMPUTERNAME\$user", $secret)
# A directory of that user's own: the process started for it inherits this
# session's environment (the administrator's %LOCALAPPDATA%), so its vault is
# named explicitly.
$work = Join-Path $env:PUBLIC 'zp-smoke'
New-Item -ItemType Directory -Force -Path (Join-Path $work 'Vault') | Out-Null
& icacls $work /grant "${user}:(OI)(CI)F" | Out-Null
$userVault = Join-Path $work 'Vault\vault.zpvault'
function Invoke-AsUser([string[]]$Arguments, [string[]]$Answers = @()) {
    Set-Content -LiteralPath "$work\in.txt" -Value $Answers
    $Arguments = @('--vault', "`"$userVault`"") + $Arguments
    # Not -Wait: that waits for every process the client starts, and the
    # daemons it starts keep running.
    $process = Start-Process -FilePath $cli -ArgumentList $Arguments -Credential $credential `
        -LoadUserProfile -WorkingDirectory $work -PassThru `
        -RedirectStandardInput "$work\in.txt" -RedirectStandardOutput "$work\out.txt" `
        -RedirectStandardError "$work\err.txt"
    if (-not $process.WaitForExit(60000)) {
        $process.Kill()
        throw "as ${user}: zp-cli $($Arguments -join ' ') did not finish within 60 s"
    }
    $output = (Get-Content -LiteralPath "$work\out.txt" -Raw) + (Get-Content -LiteralPath "$work\err.txt" -Raw)
    if ($process.ExitCode -ne 0) { throw "as ${user}: zp-cli $($Arguments -join ' ') failed: $output" }
    return $output
}
try {
    $created = Invoke-AsUser @('--insecure-software-keystore', 'init') @($password, $password)
    Assert ($created -match 'totp:\s+available') 'a standard user created a vault'
    $status = Invoke-AsUser @('daemon', 'status')
    Assert ($status -match 'sandbox: yes') "the standard user's daemon runs in its sandbox"
    $added = Invoke-AsUser @('--insecure-software-keystore', 'add', 'totp') @($totpUri)
    Assert ($added -match 'added ([0-9a-f]{32})') "the standard user's TOTP worker runs"
    Invoke-AsUser @('daemon', 'stop') | Out-Null
} finally {
    Remove-LocalUser -Name $user -ErrorAction SilentlyContinue
}

# 7. Uninstall. A setup that failed would have left its log; that goes too.
$setupWork = Join-Path $env:ProgramFiles 'ZeroPass Setup'
New-Item -ItemType Directory -Force -Path $setupWork | Out-Null
Set-Content -LiteralPath (Join-Path $setupWork 'setup.log') -Value 'what a setup that failed wrote'
& (Join-Path $destination 'uninstall.ps1')
Assert (-not (Test-Path $destination)) 'the programs are gone'
Assert (-not (Test-Path -LiteralPath $setupWork)) "a failed setup's log is gone"
Assert ($null -eq (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').PSObject.Properties['ZeroPass']) 'nothing starts at logon any more'
Assert (-not (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZeroPass')) 'ZeroPass is no longer listed'
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
Assert (-not ($machinePath -split ';' -contains $destination)) 'the PATH no longer holds the installation'
$pathAfter = Get-RawPath
Assert ($pathAfter.Kind -eq $pathBefore.Kind -and $pathAfter.Value -ceq $pathBefore.Value) 'the PATH is exactly as before the installation'
Assert (@(Get-SyncDaemonRules).Count -eq 0) 'no firewall rule for the sync daemon is left'
Assert (-not (Test-Path $shortcut)) 'the Start menu entry is gone'
Assert (-not ($nativeHostKeys | Where-Object { Test-Path $_ })) 'the extension bridge is no longer registered'
Assert (Test-Path $vault) 'the vault was kept'
Write-Host 'smoke test passed'
