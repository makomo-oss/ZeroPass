# ZeroPass
Zero-server, offline-first password &amp; passkey manager. Syncs instantly across devices via local Wi-Fi and Bluetooth — without touching the internet.

## Status

Under development; not ready for real secrets yet. The plan and progress are in [`.claude/PLAN.md`](.claude/PLAN.md), the design in [`docs/`](docs/).

How to use ZeroPass, back it up and recover it, and how it protects your vault: [`docs/user/`](docs/user/README.md). To report a vulnerability: [`SECURITY.md`](SECURITY.md).

## Installing on Windows

**[Download the latest release](https://github.com/makomo-oss/ZeroPass/releases/latest)** (Windows 11 on x64; the first beta is still to come) and run `ZeroPass-<version>-windows-x64-setup.exe`. Or, in PowerShell:

```powershell
irm https://github.com/makomo-oss/ZeroPass/releases/latest/download/install-zeropass.ps1 | iex
```

which downloads the setup of the latest release, checks that it is the file the release names (and, with the [GitHub CLI](https://cli.github.com) signed in, that this repository built it) and runs it. Either way, Windows asks once for administrator rights: ZeroPass goes to `C:\Program Files\ZeroPass` for every user of the PC and starts at logon for users who have a vault. Then open ZeroPass from the Start menu to create your vault, which is kept in `%LOCALAPPDATA%\ZeroPass\Vault`. The release's zip holds the same files, with the `install.ps1` that the setup runs. Why it is installed this way: [ADR-0008](docs/adr/0008-windows-installation.md), [ADR-0016](docs/adr/0016-setup-and-update-checks.md). Step by step: the [user guide](docs/user/guide.md#install-on-windows).

The beta is not code-signed yet: Windows SmartScreen may say that it does not know the publisher (**More info**, then **Run anyway**).

To build and install it yourself:

```powershell
# Build the package, its setup and its zip (in target\package)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
# Install it for every user of this PC (Windows asks for administrator rights)
.\target\package\ZeroPass-0.0.0-windows-x64-setup.exe
```

## Releases and updates

Releases go to this repository's [Releases](https://github.com/makomo-oss/ZeroPass/releases) page; ZeroPass runs no server. On Windows, ZeroPass checks for a newer release when it opens, at most once in 20 hours (**Settings > Updates** turns this off, or checks now). A separate program that never opens your vault, `zp-update`, reads the update information of the latest release, and ZeroPass offers the new version only if the project's owner signed that information with the key below. **Update** downloads the release's setup, checks it against the signed information and runs it; your vault is kept. You can also update by running the new release's setup, or the line above, again. How it works: [docs/spec/update.md](docs/spec/update.md).

The update information is signed with this [minisign](https://jedisct1.github.io/minisign/) public key (Ed25519, key ID `6986E5707040B376`):

```
RWR2s0BwcOWGab2Q/MgJlrvdRTsyGVu5uQiMi5R9rv0ztLVsi63Rq2t+
```

To check a release's update information yourself, download `update.json` and `update.json.minisig` from it and run `minisign -Vm update.json -P RWR2s0BwcOWGab2Q/MgJlrvdRTsyGVu5uQiMi5R9rv0ztLVsi63Rq2t+`.

Every file of a release can be checked. `gh attestation verify <file> --repo makomo-oss/ZeroPass` shows the workflow run and the commit that built it. The build is reproducible: build the same commit with `scripts\package-windows.ps1` and compare the two packages with `scripts\compare-packages.ps1` (the release's `buildinfo.txt` names the tools it was built with). Why it works this way: [ADR-0015](docs/adr/0015-releases-and-updates.md).

## Letting an AI agent sign in for you (MCP)

`zp-broker` is an MCP server (standard input and output) through which an AI agent can ask ZeroPass to sign it in to a website with one of your logins. You approve each request on your own device (Windows Hello, or the ZeroPass app on a paired phone). When the agent then opens the site in its browser, the ZeroPass extension signs in there by itself: it opens the sign-in page, fills in the user name and password, sends them and checks that it worked, asking you again before it fills in a one-time code. If signing in fails, it empties the fields first, and does not try again. The agent never receives a password; it gets a tab that is signed in. How it works and what it cannot prevent: [`docs/spec/broker.md`](docs/spec/broker.md).

Register it with your agent, for example Claude Code:

```powershell
claude mcp add zeropass -- "C:\Program Files\ZeroPass\zp-broker.exe"
```

or, for clients configured with JSON:

```json
{ "mcpServers": { "zeropass": { "command": "C:\\Program Files\\ZeroPass\\zp-broker.exe" } } }
```

The browser the agent drives needs the ZeroPass extension. Do not let the agent run JavaScript in that browser's pages, read its network traffic or reach its DevTools, and lock your vault before giving an agent a shell: any of these could let it read what ZeroPass fills in or keeps.

Every request is recorded. To see them, and to end one that waits, was approved, or is signing in, open **AI sign-ins** in the desktop application (or **Devices → AI sign-in requests** on a paired phone), or run `zp-cli agent log` and `zp-cli agent revoke <ID>` (`--all` for every open request). Locking the vault ends them too.

## License

ZeroPass is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3, as published by the Free Software Foundation. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.
