<!--
The release workflow starts the notes of a draft release from this file, with
{version} replaced. Write what changed, check the rest, then publish the draft.
-->

## What changed

(Write what changed in {version}. For a security fix, say which versions are affected.)

## Install or update (Windows)

Download `ZeroPass-{version}-windows-x64-setup.exe` and run it, or in PowerShell:

```powershell
irm https://github.com/makomo-oss/ZeroPass/releases/latest/download/install-zeropass.ps1 | iex
```

Windows asks once for administrator rights. The zip, `ZeroPass-{version}-windows-x64.zip`, holds the same files: extract it and run `install.ps1` as `README.txt` in it says. To update, choose **Update** when ZeroPass offers this release, or install it in the same way: your vault stays as it is.

## Check what you downloaded

- **Where it was built**: `gh attestation verify ZeroPass-{version}-windows-x64-setup.exe --repo makomo-oss/ZeroPass` shows the workflow run and the commit that built the file. The same works for every file of the release but `update.json.minisig`, which the owner adds.
- **Checksums**: `SHA256SUMS` lists the SHA-256 of every file the workflow made.
- **Update information**: `update.json` names the setup with its size and SHA-256, and `update.json.minisig` is the owner's minisign signature of it (the public key is in the README). ZeroPass checks both before it offers this release.
- **Code signature**: this release is **not code-signed** yet: your browser or Windows may warn about it (SmartScreen: **More info**, then **Run anyway**), and `install.ps1` says the files are unsigned.
- **Build it yourself**: the build is reproducible. `ZeroPass-{version}-windows-x64.buildinfo.txt` names the commit and the tools, and lists the SHA-256 of every file before signing. Build the same commit with `scripts\package-windows.ps1` and compare with `scripts\compare-packages.ps1`. The setup holds the zip's files: `ZeroPass-{version}-windows-x64-setup.exe --extract <folder>` writes them out, to compare in the same way.

Software bills of materials (CycloneDX): `ZeroPass-{version}-sbom.zip`.
