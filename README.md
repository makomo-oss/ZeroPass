# ZeroPass
Zero-server, offline-first password &amp; passkey manager. Syncs instantly across devices via local Wi-Fi and Bluetooth — without touching the internet.

## Status

Under development; not ready for real secrets yet. The plan and progress are in [`.claude/PLAN.md`](.claude/PLAN.md), the design in [`docs/`](docs/).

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

## Letting an AI agent sign in for you (MCP)

`zp-broker` is an MCP server (standard input and output) through which an AI agent can ask to sign in to a website with one of your logins. You approve each request on your own device (Windows Hello, or the ZeroPass app on a paired phone). The ZeroPass extension then fills the sign-in page in the browser the agent uses, and the password goes into the page only as the form is sent. The agent never receives a password. How it works and what it cannot prevent: [`docs/spec/broker.md`](docs/spec/broker.md).

Register it with your agent, for example Claude Code:

```powershell
claude mcp add zeropass -- "C:\Program Files\ZeroPass\zp-broker.exe"
```

or, for clients configured with JSON:

```json
{ "mcpServers": { "zeropass": { "command": "C:\\Program Files\\ZeroPass\\zp-broker.exe" } } }
```

The browser the agent drives needs the ZeroPass extension. Do not let the agent run JavaScript in that browser's pages or reach its DevTools, and lock your vault before giving an agent a shell: either way it could read what ZeroPass fills in or keeps.

Every request is recorded. To see them, and to end one that waits or was approved and not used yet, open **AI sign-ins** in the desktop application (or **Devices → AI sign-in requests** on a paired phone), or run `zp-cli agent log` and `zp-cli agent revoke <ID>` (`--all` for every open request). Locking the vault ends them too.

## License

ZeroPass is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3, as published by the Free Software Foundation. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.
