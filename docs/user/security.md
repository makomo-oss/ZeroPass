# How ZeroPass protects your vault

This document describes the security design of ZeroPass's first beta (December 2026) for users and reviewers. It summarizes the threat model and the specifications in [`docs/`](../README.md) (in Japanese); where they differ, the specifications are right.

**ZeroPass has not had an external security audit yet.** One is planned before a stable release.

## In short

- **No server, no account.** ZeroPass's makers run no server, so there is no account database to breach and nothing of yours on a machine they control. Your vault exists only on your devices.
- **Devices sync only with each other, nearby**: over the local network, with packets that cannot leave it, or over Bluetooth. Every connection is end-to-end encrypted and authenticated.
- **Three keys, not one.** Logins and notes open with your master password. One-time codes and passkeys open only with the device's own hardware key (Windows Hello, or Android's Keystore with the screen lock), which asks you to confirm every time they open, every passkey you use, and every code the browser extension fills in. A stolen master password does not reveal your second factors or passkeys.
- **The keys live in a sandbox without network access.** The program that holds them cannot connect anywhere, and the programs that talk to the network or the browser hold no keys.
- **The browser extension and AI agents never hold your passwords.** The extension gets one login at a time, for the site you are on; an AI agent gets a signed-in tab, never a password.
- **Builds are reproducible and their origin can be checked.** ZeroPass offers an update only when the project's owner signed it, and installs one only when you choose to.

## Who it protects you from

ZeroPass is designed against ([threat model](../threat-model.md) §3):

- someone who steals a device, or copies a vault file or a backup;
- someone on the same Wi-Fi or within Bluetooth range, who can watch, replay or tamper with traffic;
- phishing sites and look-alike domains;
- other programs running under your Windows account, as far as an application can: they are kept out of ZeroPass's memory and requests, but not completely ([What ZeroPass does not protect against](#what-zeropass-does-not-protect-against));
- a malicious website or app, and a compromised browser extension or AI agent, which can do only the narrow things its role allows;
- someone who tampers with ZeroPass's dependencies or its releases: reproducible builds and provenance checks expose a changed build;
- ZeroPass's makers themselves: they hold no data of yours, and an update reaches your PC only if you choose to install it, built by a public workflow from public code.

## Cryptography

| Use | Algorithm | Library (Rust) |
|---|---|---|
| Encryption | XChaCha20-Poly1305 (256-bit keys, 192-bit random nonces) | `chacha20poly1305` |
| Master password | Argon2id v1.3, 64 MiB, time cost calibrated to about 0.5 s (at least 3), one lane | `argon2` |
| Key derivation | HKDF-SHA256 | `hkdf`, `sha2` |
| Device signatures | Ed25519 | `ed25519-dalek` |
| Sync and pairing channels | Noise (`IK` and `XXpsk3`, X25519, ChaCha20-Poly1305, SHA-256) | `snow`, `x25519-dalek` |
| Passkeys | ES256 (P-256) and EdDSA (Ed25519) | `p256`, `ed25519-dalek` |
| One-time codes | TOTP with HMAC-SHA1, -SHA256 or -SHA512 | `hmac` |

ZeroPass uses only these established primitives and protocols, from widely used open-source libraries, and designs no cipher of its own.

### Keys

- **Three vault keys**, each a random 256-bit key: one for logins and notes (the password domain), one for one-time codes, one for passkeys. None is derived from another or from the master password ([crypto.md](../spec/crypto.md) §3).
- **The password domain's key** is wrapped with a key derived from the master password: Argon2id with a random 16-byte salt, then HKDF. The master password is never stored. ZeroPass asks for at least 12 characters; it does not estimate a password's strength beyond that.
- **The one-time code and passkey keys** are wrapped only with a key from the device's hardware key store, which verifies the user every time:
  - Windows Hello keeps an RSA key that never leaves it. ZeroPass has it sign a random challenge (PKCS #1 v1.5 signatures are deterministic) and derives the wrapping key from the signature with HKDF. On a PC without a TPM, Windows protects that key in software.
  - Android's Keystore keeps an HMAC key, in StrongBox or the TEE where the phone has one, usable only after the screen lock or a strong biometric. It is used the same way.
  - The code makes wrapping these keys with a password-derived key impossible: the domains are part of the key types.
- **Each item** (a login, a note, a code, a passkey) is encrypted with a fresh random key each time it is written, which is in turn wrapped with its domain's vault key. The associated data binds every ciphertext to its vault, domain, item, version and writing device, so a ciphertext cannot be moved to another place in the vault without failing to decrypt ([crypto.md](../spec/crypto.md) §4, §9).
- **The recovery key** is 256 random bits (written as 55 characters with a 16-bit check). It wraps each vault key separately through HKDF, in the vault file of the device where it was made.
- **Keys in memory** are wiped after use, and the long-lived ones are kept in memory pages locked out of the page file (as far as the OS allows).

### What the vault file shows without the keys

Item titles, addresses, user names, kinds and contents are all encrypted. Left in the clear are: item IDs, their domains, timestamps, the writing device's ID, key generations, deletion marks and the sizes of the ciphertexts; the operations' sequence numbers; the device list (names and public keys); the key derivation's parameters; and the vault ID ([threat model](../threat-model.md) A7).

The file also keeps this device's channel key (for sync) in the clear, so that the device can sync while locked. Someone with a copy of the file can, while near your other devices, sync as this device and receive what changes later: encrypted, and only readable with the keys ([threat model](../threat-model.md) §9).

## Sync and pairing

- **Every change is an operation signed** with the writing device's Ed25519 key, ordered with a hybrid logical clock. Devices exchange the operations the other lacks; for each item, the newest version wins, and the older ones stay in its encrypted history ([sync.md](../spec/sync.md)).
- **Sync sessions** use Noise `IK`: the connecting device knows the other's public key from the vault's device list, and its own identity is encrypted, so an eavesdropper cannot tell which device connected. Each side checks that the other is a device of the vault that has not been revoked ([pairing.md](../spec/pairing.md)).
- **Pairing** uses Noise `XXpsk3` with a 32-byte one-time secret carried by the QR code or the pairing code, valid for 60 seconds and once. Someone who has not seen the code cannot get between the devices; someone who sees it can only ask to join, and the user confirms the new device by its name on the device that has the vault.
- **Revoking a device** replaces every vault key. The other devices pass the new keys on to each other as they sync; the revoked device gets nothing new. Recovering from a recovery kit revokes every earlier device the same way.

### On the network

- **Local network**: devices find each other with mDNS, but advertise only an 8-byte tag that changes every 15 minutes and that only devices of the same vault (or revoked from it) can compute: no name, no vault or device ID ([lan.md](../spec/lan.md)). Connections are made only to and from private and link-local addresses, with an IP TTL (hop limit) of 1, so no packet of a sync passes a router. Windows Firewall lets in only the local subnet.
- **Bluetooth**: the same rotating tags over a GATT service; the phone's and PC's Bluetooth addresses are randomized by the OS. The service's ID is fixed, so it shows that a ZeroPass device is nearby, but not whose or which ([ble.md](../spec/ble.md)).

## On a Windows PC

ZeroPass runs as several programs, so that no single one both holds keys and talks to the outside ([ADR-0004](../adr/0004-process-architecture.md), [ipc.md](../spec/ipc.md)):

| Program | Holds | Talks to |
|---|---|---|
| `zp-vaultd`, the vault daemon | The vault keys, in separate processes: logins and notes; one-time codes; passkeys | Only ZeroPass's own programs, through local pipes. **No network**: it runs in an AppContainer with no capabilities, which cannot reach the network, nor your files except the vault's folder |
| `zp-keyagent` | No vault key. It asks Windows Hello to sign, and hands the result to the vault daemon, sealed for it | Windows Hello |
| `zp-syncd`, the sync daemon | No vault key: it carries encrypted operations | The local network, Bluetooth |
| `zp-update` | No vault key, and no connection to the vault daemon: only the public key that update information must be signed with | github.com, when it checks for updates |
| `zp-nmh`, the extension's bridge | Nothing | The browser extension |
| `zp-broker` | Nothing | An AI agent (MCP, over standard input and output) |
| `zeropass` and `zp-cli` | What the user is looking at | The user |

- **Who may talk to the vault daemon**: before reading anything, the daemon checks the program on the other end. Only ZeroPass's own programs, installed in the same folder, are let in, each with a role that limits what it may ask: the bridge may ask for one login matching the page's origin, never for the list of your vault; no request returns a one-time code's secret. The clients check the daemon in the same way before sending a master password. This relies on the folder (`C:\Program Files\ZeroPass`) being writable only by administrators ([ADR-0008](../adr/0008-windows-installation.md)); ZeroPass does not additionally check signatures ([ADR-0015](../adr/0015-releases-and-updates.md) §7).
- **Hardening** ([hardening.md](../spec/hardening.md)): the daemons and `zp-update` write no crash dumps; their access rights deny your other programs reading their memory, injecting threads or attaching a debugger; they look for libraries only in System32, not beside the program or in the current folder; dynamic code and remote images are blocked. The vault's keys are wiped from memory when they lock.
- **Locking**: the daemon locks by itself, 5 minutes after the last use of logins and notes, 1 minute for one-time codes and passkeys. Requests of AI agents do not count as use.
- **Clipboard**: copied passwords and codes are kept out of the clipboard history and its cloud sync, and removed after 30 seconds unless something else was copied meanwhile.

## On Android

- The app runs the vault in a separate, isolated process with no network, no files and no Keystore of its own. The app's main process (screens, Keystore, Bluetooth and network, autofill) never holds a vault key ([android.md](../spec/android.md)).
- Autofill offers a website's logins only in browsers ZeroPass knows, recognized by their signing certificate, and an app's logins only to the app they were saved for. Passkeys are offered only to those browsers.
- Android's backup of the app's data is turned off. Release builds keep their screens out of screenshots and the recent apps list. Copied secrets are marked as sensitive (Android 13 and later) and removed after 30 seconds.

## The browser extension

- It stores no password and cannot list the vault ([extension.md](../spec/extension.md)). For each field you fill in, it asks for one login, and the vault daemon checks that the login belongs to the page: the same origin, or the same registrable domain under the public suffix list; never an `http` page for a login saved for `https`; and international domain names are compared in their Punycode form, so look-alike characters do not match.
- One-time codes: Windows Hello confirms every code the extension fills in, even when the codes are unlocked, so a compromised extension or bridge cannot take them silently.
- **Passkeys**: ZeroPass acts as the authenticator. It checks the relying party ID against the page (`https` only, or `localhost`; no public suffix; nothing outside the page's registrable domain), and Windows Hello confirms every creation and use. Passkeys sync to your other devices: ZeroPass reports them as eligible for backup, and as backed up once the vault has another device. It keeps no signature counter ([passkey.md](../spec/passkey.md)).

## Letting AI agents sign in

An AI agent can ask ZeroPass, through `zp-broker`, to sign it in to a website ([broker.md](../spec/broker.md)):

- No secret goes to the agent: no request it can make has a field for one.
- You approve each request on your own device (Windows Hello, or the app on a paired phone). The approval shows only what ZeroPass checked itself (the site, the login, the time) and the agent's unverified name, never words written by the agent.
- An approval covers one site, one login and one attempt, which must start within 2 minutes and end within 3. One request waits at a time, at most 10 are made in an hour, and after one ends unapproved, the next waits a minute. Locking the vault ends them all.
- ZeroPass opens the sign-in page, fills it in, submits it and checks the result itself. If signing in fails, it empties the fields before it tells the agent.
- Every request and decision is recorded in the vault's audit log.

What this cannot prevent: an agent that can run JavaScript in its browser's pages, read its network traffic or open its DevTools can read the password ZeroPass types there. And an agent with a shell, running as you, can use `zp-cli` like you while the vault is unlocked.

## Releases and updates

On Windows, ZeroPass checks for updates when it opens, at most once in 20 hours (**Settings > Updates** turns this off), and offers a newer release; it installs one only when you choose **Update** and give Windows administrator rights ([ADR-0016](../adr/0016-setup-and-update-checks.md)). No part of ZeroPass that holds keys has network access: the check is made by `zp-update`, which never opens your vault. ZeroPass offers a release only if its update information carries the signature of a key that the project's owner keeps on their own computer, never in GitHub: someone who takes over the GitHub account or the release workflow cannot offer an update without that key, and nobody can push an update to anyone who does not choose to install it ([ADR-0015](../adr/0015-releases-and-updates.md)).

- Releases are on GitHub. Each is built by a GitHub workflow from a tagged commit, built a second time on another machine in another folder, and published only if both builds are the same, after the owner checks the draft.
- **Reproducible builds**: anyone can build the same commit with the same tools (named in the release's `buildinfo.txt`) and compare the result with the release (`scripts/compare-packages.ps1`, which leaves signatures out).
- **Provenance**: every file the workflow makes carries a GitHub artifact attestation (Sigstore), checked with `gh attestation verify`, which names the workflow run and the commit, and `SHA256SUMS` lists them. The owner adds one file: the signature of the update information, `update.json.minisig`.
- **The setup** holds the same files as the zip (`--extract <folder>` writes them out to compare) and runs the same `install.ps1`, from a folder under Program Files that only administrators can change. The one-line installation checks the setup's SHA-256 against the release's own script and, where the GitHub CLI is signed in, its attestation.
- **Update checks**: `zp-update` asks only github.com, over HTTPS (Windows's own HTTP client, with your proxy settings, without cookies or credentials), and tells it nothing but the version installed (and, as any connection does, your computer's address). It checks the signature of the update information (minisign: Ed25519), offers only a newer version, and runs a setup only after checking its size and SHA-256 against the signed information, while holding the file so that nothing else can change it. It runs hardened like the sync daemon.
- **SBOM**: each release has CycloneDX bills of materials for every program and for the web parts.
- **Code signing**: the beta is not code-signed yet. When it is, no long-lived signing key will be kept in GitHub.
- **Dependencies**: CI checks every change, and every week the code as it is, against known vulnerabilities (`cargo-deny`, `cargo-audit`, `npm audit`), allowed licenses and sources, and that the programs that must stay offline depend on no networking library. The release workflow uses only GitHub's own actions, pinned to their commits, and no caches.

## What ZeroPass does not protect against

- **A device under someone else's control while unlocked**: malware with administrator rights, or a compromised operating system, can read the keys of whatever is unlocked. ZeroPass limits the harm to the unlocked parts and the time they stay open: with only your logins open, your one-time codes and passkeys stay safe.
- **Programs running under your own account**, short of that: ZeroPass makes their work harder, not impossible. Such a program could drive ZeroPass's own command line while the vault is unlocked, read the clipboard within the 30 seconds, or watch the browser. A compromised browser extension can ask for the logins of any site it claims to be on.
- **What a device already had**: revoking a device stops what comes next, not what it already received. If it was stolen, change its passwords. A revoked device that gets hold of a remaining device's vault file can derive the vault's newer keys from it.
- **A vault file and a guessable master password**: whoever copies a vault file can guess the master password offline, slowed down by Argon2id. Use a long master password.
- **Losing everything**: with no server, a vault whose every device is lost, without a recovery kit and backup or an export, is gone ([Backup and recovery](recovery.md)).
- **Weaker hardware**: on a PC without a TPM, or a phone with only a software Keystore, the hardware key is protected by the operating system alone. Flaws in Windows Hello, the Keystore or a biometric sensor are out of ZeroPass's reach.
- **Conflicts**: when two devices change the same item while apart, the newer change wins. The other version is kept, encrypted, in the item's history, but there is no screen to see it yet.
- **Wrong clocks**: one-time codes depend on the device's clock, and ZeroPass does not warn about a clock that is off.
- **Quantum computers**: the key exchange and signatures (X25519, Ed25519, P-256) would not withstand them. The vault's own encryption is symmetric and not affected in the same way.
- **What you give away**: ZeroPass cannot stop you from handing a secret to someone, or someone from forcing you to.

The full lists, and the reasons, are in the [threat model](../threat-model.md), §7 to §9.

## Reporting a vulnerability

Please report it privately, as [SECURITY.md](../../SECURITY.md) explains, not in a public issue.
