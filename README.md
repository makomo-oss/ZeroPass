# ZeroPass
Zero-server, offline-first password &amp; passkey manager. Syncs instantly across devices via local Wi-Fi and Bluetooth — without touching the internet.

## Status

Under development; not ready for real secrets yet. The plan and progress are in [`.claude/PLAN.md`](.claude/PLAN.md), the design in [`docs/`](docs/).

How to use ZeroPass, back it up and recover it, and how it protects your vault: [`docs/user/`](docs/user/README.md). To report a vulnerability: [`SECURITY.md`](SECURITY.md).

## Installing on Windows (development builds)

```powershell
# Build the package (target\package\ZeroPass-<version>-windows-x64)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
# Install it for every user of this PC (as administrator)
powershell -NoProfile -ExecutionPolicy Bypass -File .\target\package\ZeroPass-0.0.0-windows-x64\install.ps1
# Then, as yourself, in a new terminal
zp-cli init
```

ZeroPass goes to `C:\Program Files\ZeroPass` and starts at logon for users who have a vault; your vault is kept in `%LOCALAPPDATA%\ZeroPass\Vault`. Why it is installed this way: [ADR-0008](docs/adr/0008-windows-installation.md).

## Releases and updates

Releases go to this repository's [Releases](https://github.com/makomo-oss/ZeroPass/releases) page (the first beta is still to come). ZeroPass runs no server and never checks for updates by itself: watch the releases to hear of new versions, and update by running the new package's `install.ps1` (your vault is kept).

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
