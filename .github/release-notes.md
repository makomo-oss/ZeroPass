<!--
The release workflow starts the notes of a draft release from this file, with
{version} replaced. Write what changed, check the rest, then publish the draft.
-->

## What changed

(Write what changed in {version}. For a security fix, say which versions are affected.)

## Install or update (Windows)

Download `ZeroPass-{version}-windows-x64.zip`, check it (below), extract it and run `install.ps1` as `README.txt` in the package says. To update, run the new package's `install.ps1`: your vault stays as it is. ZeroPass never checks for updates by itself; watch this repository's releases to hear of new ones.

## Check what you downloaded

- **Where it was built**: `gh attestation verify ZeroPass-{version}-windows-x64.zip --repo makomo-oss/ZeroPass` shows the workflow run and the commit that built the file. The same works for every file of the release.
- **Checksums**: `SHA256SUMS` lists the SHA-256 of every file.
- **Code signature**: this release is **not code-signed** yet: your browser or Windows may warn about it, and `install.ps1` says the files are unsigned.
- **Build it yourself**: the build is reproducible. `ZeroPass-{version}-windows-x64.buildinfo.txt` names the commit and the tools, and lists the SHA-256 of every file before signing. Build the same commit with `scripts\package-windows.ps1` and compare with `scripts\compare-packages.ps1`.

Software bills of materials (CycloneDX): `ZeroPass-{version}-sbom.zip`.
