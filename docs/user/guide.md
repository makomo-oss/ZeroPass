# ZeroPass user guide

This guide is for ZeroPass's first beta. Screens and commands may still change.

## How ZeroPass works

- **Your vault** is one file on each of your devices. On Windows it is `%LOCALAPPDATA%\ZeroPass\Vault\vault.zpvault`. Everything in it is encrypted.
- **Your master password** opens your logins and secure notes. Each device has its own master password. Nobody can reset it, so make a recovery kit ([Backup and recovery](recovery.md)).
- **Windows Hello** (on a phone: its screen lock or biometrics) opens your one-time codes and passkeys, and asks you to confirm every time it does. The master password alone cannot open them: someone who learns it still does not get your one-time codes or passkeys.
- **Your devices sync directly** with each other when they are on the same local network (the same subnet) or within Bluetooth range. Nothing goes over the internet. The part of ZeroPass that holds your keys runs without network access.
- **ZeroPass locks by itself**: logins and notes after 5 minutes without use, one-time codes and passkeys after 1 minute.

## What you need

- Windows 11 on x64. Windows 10 may work, but has not been tried.
- Windows Hello for your Windows account, for one-time codes and passkeys. A PIN is enough: Settings > Accounts > Sign-in options. Without it, ZeroPass keeps logins and notes only, until you set it up.
- For the browser extension: Chrome, Edge or Firefox.
- For the phone app: Android 8.0 or later, with a screen lock. It is not in Google Play yet ([The Android app](#the-android-app)).

There is no package for Linux or macOS.

## Install on Windows

There are three ways, which install the same files for every user of the PC. Windows asks for administrator rights once. ZeroPass goes to `C:\Program Files\ZeroPass`, where only administrators can change it: ZeroPass trusts its own programs by that place. The installer also adds ZeroPass to the Start menu and the `PATH`, starts it at logon for each user who has a vault, lets the sync daemon accept connections from your local subnet through Windows Firewall, and registers the uninstaller under "Installed apps".

- **The setup**: download `ZeroPass-<version>-windows-x64-setup.exe` from the [latest release](https://github.com/makomo-oss/ZeroPass/releases/latest) and run it. When it is done, it offers to open ZeroPass.
- **One line**: in PowerShell (not as administrator), run

  ```powershell
  irm https://github.com/makomo-oss/ZeroPass/releases/latest/download/install-zeropass.ps1 | iex
  ```

  It downloads the setup of the latest release, checks that it is the file the release names (its SHA-256) and, if the [GitHub CLI](https://cli.github.com) is installed and signed in, that this repository built it, then runs it.
- **The zip**: download `ZeroPass-<version>-windows-x64.zip`, extract it, and in the extracted folder run

  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
  ```

To check a file before you run it, with the GitHub CLI:

```powershell
gh attestation verify ZeroPass-<version>-windows-x64-setup.exe --repo makomo-oss/ZeroPass
```

It shows the workflow run and the commit that built the file, and fails if the file was not built there. (Comparing `Get-FileHash` with the release's `SHA256SUMS` only shows that the download is complete, not where it came from.)

Beta releases are not code-signed yet, so Windows may warn about them: SmartScreen says that it does not know the publisher (choose **More info**, then **Run anyway**), and where Smart App Control is on, it may refuse to run them. If the setup fails, it says why; with `--quiet`, it leaves what it wrote in `C:\Program Files\ZeroPass Setup\setup.log`.

## Create your vault

1. Open ZeroPass from the Start menu.
2. Under **Create your vault**, choose a master password of at least 12 characters. A few unrelated words are easier to remember than a short password. Choose **Create vault**; Windows Hello asks you to confirm, up to twice (once for your one-time codes, once for your passkeys).
3. If Windows Hello is not set up, ZeroPass says so. Set up a PIN and choose **Create vault** again, or choose **Create without Windows Hello**: you can add one-time codes and passkeys on this PC later (it offers **Set up one-time codes on this PC** once Windows Hello is set up).
4. Make a recovery kit right away: **Settings > Recovery kit > Make a recovery kit**. Write the recovery key down on paper and choose **I have written it down**. Then back up the vault file ([Backup and recovery](recovery.md)). ZeroPass shows a reminder until a recovery kit exists.

To move your passwords in, use **Settings > Import**: exports of Chrome, Edge, Firefox, Bitwarden (JSON or CSV), 1Password (CSV) or ZeroPass. Such files (except ZeroPass's own) hold your passwords in the clear: delete them once the import is done.

The command line can do all of this too: `zp-cli init`, `zp-cli recovery-kit`, `zp-cli import <file>` (`zp-cli --help` lists every command).

## Using the vault

- **Logins**, **Secure notes**, **One-time codes**, **Passkeys** and **Password generator** are in the side bar. **Lock** locks everything at once.
- **One-time codes**: choose **Show one-time codes** (Windows Hello confirms), and **Add** a code from the site's setup key (an `otpauth://` address; the secret itself is never shown again). **Hide codes** locks them at once.
- **Passkeys** lists the passkeys sites made with ZeroPass; Windows Hello confirms before it shows them.
- **Copying** a password or a code: ZeroPass empties the clipboard 30 seconds later (unless you copied something else meanwhile), and keeps it out of the clipboard history and its cloud sync.
- **Settings** also changes the master password (of this device only) and makes an **Encrypted export** of the whole vault ([Backup and recovery](recovery.md)).

## The browser extension

Until the extension is in the browsers' stores, load it from the installed copy:

- **Chrome or Edge**: open `chrome://extensions` (`edge://extensions`), turn on **Developer mode**, choose **Load unpacked** and pick `C:\Program Files\ZeroPass\browser-extension\chrome`.
- **Firefox**: open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on** and pick `C:\Program Files\ZeroPass\browser-extension\firefox\manifest.json`. Firefox removes it when it closes, until the extension is published.

How it behaves:

- **Filling in**: click into a user name or password field: ZeroPass lists the logins for this site (or says "ZeroPass is locked."). Pick one, and only that login's password leaves the vault. A login is offered only on its own site: on the exact address it was saved for, or on the same registrable domain (`www.example.com` and `login.example.com`), never on a look-alike domain, and a login saved for `https` is never filled into an `http` page. Unlock ZeroPass in the desktop application first.
- **Saving**: when you sign in with a password ZeroPass does not have, it offers to **Save** it (or to **Update** the login whose password changed). **Not now** forgets it.
- **One-time codes**: click into a one-time code field and pick the login; Windows Hello confirms every time, even when the codes are open.
- **Passkeys**: when a site offers to create a passkey or to sign in with one, ZeroPass asks whether to use it (**Save in ZeroPass** / **Use ZeroPass**) or to leave it to the browser (**Use another device or key**). Windows Hello confirms every passkey.

The extension keeps no password, and it cannot list your vault: it asks ZeroPass for one login at a time, for the page you are on.

## More devices

Every device of a vault holds the whole vault and syncs it with the others. Each has its own master password.

**Add a computer**:

1. On a computer that has the vault: **Devices > Add a device**. It shows a pairing code and a QR code, valid for one minute, once.
2. On the new computer (with ZeroPass installed): open ZeroPass and choose **Join a vault from another device instead**. Enter the code, a name for this device and a master password for this device, and choose **Join**. Both computers must be on the same network.
3. On the first computer, check the name and choose **Add the device** (or **Refuse**). Windows Hello may ask on both.

Anyone who sees the code while it is valid can ask to join, which is why you confirm by the device's name.

**Add a phone**: on the phone, choose **Join a vault from another device instead**, then **Scan the code and join**, and scan the QR code that **Add a device** shows; then confirm on the computer as above. The phone and the computer talk over Bluetooth for this: turn it on on both.

**Sync**: devices sync by themselves when they find each other, on the local network or over Bluetooth. **Devices > Sync now** syncs at once and shows the result. Two devices that are never near each other at the same time do not sync, except through a third device that meets both.

**A PC without Windows Hello at the time it joined** has no one-time codes or passkeys yet. Set up Windows Hello on it, then on a PC that has them choose **Devices > Add a device**, and enter the code on this PC under **Passkeys** (or **One-time codes**) > **Get the keys**. Check the name on the other PC and choose **Give the keys**.

**Revoke** a device you lost or no longer use: **Devices**, then **Revoke** on its row. ZeroPass replaces the vault's keys, and the other devices get the new ones with their next sync; the revoked device gets nothing new. What it already had stays readable to whoever holds it: if it was stolen, change the passwords it held. Revoke from a device that has every part of the vault (logins, one-time codes and passkeys), as it must open all of them.

## The Android app

The app is not published yet. Developers can build it from source ([apps/android/README.md](../../apps/android/README.md), in Japanese); such a debug build leaves out some protections of a release build, for its automated tests (it allows screenshots, and `adb` can drive it). The app needs a screen lock: the screen lock or biometrics protect your one-time codes and passkeys, as Windows Hello does on a PC.

- **Start**: **Create the vault**, or **Join a vault from another device instead** ([More devices](#more-devices)).
- **Tabs**: **Vault** (logins and notes), **Codes**, **Passkeys**, **Devices** and **Settings** (recovery kit, master password, **Lock now**, **Delete the vault on this phone**).
- **Filling in apps and websites**: in Android's settings, under **Passwords, passkeys & accounts** (the name varies by phone), choose ZeroPass. Android then offers your logins in sign-in forms; ZeroPass fills in a website's login only in browsers it knows (it checks them by their signing certificate), and an app's login only in the app it was saved for.
- **Passkeys** (Android 14 or later): in the same settings, ZeroPass can create and use passkeys for websites in those browsers.
- The app locks one-time codes and passkeys 10 seconds after you leave it. A release build hides itself from screenshots and the recent apps list.

## Letting an AI agent sign in for you

`zp-broker` is an MCP server through which an AI agent can ask ZeroPass to sign it in to a website. You approve each request on your own device (Windows Hello, or the app on a paired phone), and the ZeroPass extension in the agent's browser signs in by itself: the agent never receives a password. Register it with your agent, for example Claude Code:

```powershell
claude mcp add zeropass -- "C:\Program Files\ZeroPass\zp-broker.exe"
```

Do not let the agent run JavaScript in that browser's pages, read its network traffic or reach its DevTools, and lock your vault before giving an agent a shell: any of these could let it read what ZeroPass fills in or keeps. **AI sign-ins** in the desktop application shows every request, and ends one at once if you ask; locking the vault ends them all. The details, and what this cannot prevent: [README](../../README.md#letting-an-ai-agent-sign-in-for-you-mcp) and [broker.md](../spec/broker.md) (in Japanese).

## Update

On Windows, ZeroPass checks for updates when it opens, at most once in 20 hours. When a newer release is out, a box in the window's corner says so. **Update** downloads that release's setup, checks that it is the file named by the release's update information, which the project's owner signs, and runs it. Windows asks for administrator rights; ZeroPass closes while the new version is installed (your vault is kept, and locks), and the setup offers to open the new version. **Not now** hides the box until ZeroPass opens again.

In **Settings > Updates** you can turn the check off, or check now. To check, ZeroPass asks GitHub for the update information of its latest release: GitHub sees your computer's address and the version installed, nothing about your vault. ZeroPass offers only a newer release, and only one whose update information the owner signed. A check that fails (offline, say) shows nothing; **Check now** says why. In a terminal: `zp-update check`, `zp-update install`, `zp-update settings --automatic off`.

If **Check now** says that this build holds no key to check updates with, it cannot tell you of new versions: watch the [releases](https://github.com/makomo-oss/ZeroPass/releases) (on GitHub: **Watch > Custom > Releases**, or the feed `https://github.com/makomo-oss/ZeroPass/releases.atom`). Security fixes are announced there and in the repository's security advisories.

You can always update by installing the new release in any of the ways above: run its setup, run the one line again, or run the new zip's `install.ps1`. Your vault is kept; a running ZeroPass is ended first and locks.

## Uninstall

**Installed apps > ZeroPass > Uninstall**, or:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\ZeroPass\uninstall.ps1"
```

Your vault is kept in `%LOCALAPPDATA%\ZeroPass\Vault`. To remove it too, delete that folder, after revoking this device from another one if the vault lives on elsewhere.

## When something does not work

| What you see | What to do |
|---|---|
| "Windows Hello is not set up on this PC" | Set up a PIN in Settings > Accounts > Sign-in options, then try again. |
| The extension says "ZeroPass is locked." | Unlock ZeroPass in the desktop application. |
| The extension offers nothing on a site | The login's address must belong to the site: edit the login and check its URL. |
| **Devices** says the sync daemon is not running | Close ZeroPass and open it again (it starts the sync daemon), or sign out of Windows and back in. |
| "No other device of this vault was found nearby" | Both devices must be on the same network (same subnet), or within Bluetooth range with Bluetooth on. Some guest or public Wi-Fi networks keep devices apart. |
| One-time codes do not match the site | Check this device's clock: the codes depend on it. |
| A computer cannot open one-time codes or passkeys any more | Windows Hello was reset: see [Backup and recovery](recovery.md#windows-hello-was-reset-or-your-phones-screen-lock-was-removed). |

To report a problem, open an issue on [GitHub](https://github.com/makomo-oss/ZeroPass/issues). Never attach your vault file, an export or a recovery key, and do not report security problems there: see [SECURITY.md](../../SECURITY.md).
