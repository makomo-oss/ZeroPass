# External security audit: scope and brief

- Status: **no audit has taken place yet.** This brief is for the auditors the owner engages (`.claude/PLAN.md`, P8-02).
- Prepared: 2026-12-11, from the threat model 1.2 and the specifications as of P8-01 to P8-05. Updated 2026-12-12 for the setup and the update checks (P8-06 to P8-08).
- Before the audit, AI agents of other models than the one that wrote most of ZeroPass review it ([ai-review](ai-review/README.md), in Japanese). That is not an audit; its results, once the findings are fixed, will be given to the auditors.

ZeroPass is a password, one-time code (TOTP) and passkey manager without a server: each device holds the whole vault, and devices sync with each other directly over the local network or Bluetooth. [How ZeroPass protects your vault](user/security.md) is the overview to read first.

## Language

The specifications, the threat model and the design records (ADRs) are written in Japanese; the user documentation and the code are in English. Either the auditors read Japanese, or the owner has the documents of the scope translated first. The overview above summarizes them in English.

## Scope

In order of priority.

### 1. Cryptographic design

| Area | Specification | Questions we would like answered |
|---|---|---|
| Keys and vault encryption | [crypto.md](spec/crypto.md) | Three independent vault keys (passwords, one-time codes, passkeys); a fresh key per item version; AAD binding (crypto.md §4.1). Is the construction sound, and is rollback of a row (which the AAD does not prevent, crypto.md §4.1) adequately caught by the sync layer's version vectors? |
| Master password | crypto.md §5 | Argon2id parameters and their calibration; the bounds accepted when reading a vault (resource exhaustion). |
| Hardware key stores | crypto.md §7 | Wrapping keys are derived with HKDF from a **deterministic signature** of a random challenge: an RSA PKCS #1 v1.5 signature by a Windows Hello key (one key per Windows user, shared by all vaults; crypto.md §7.1), an HMAC by an Android Keystore key (crypto.md §7.2). Is this sound? What follows from a PC without a TPM, or a phone with a software Keystore? |
| Recovery kit | crypto.md §8 | A 256-bit recovery key wraps every vault key; recovering assigns a new device identity, revokes every earlier device and replaces the keys. |
| Encrypted export | [export.md](spec/export.md) | Passphrase-based file format (Argon2id, HKDF, XChaCha20-Poly1305, header as AAD). |
| Sync | [sync.md](spec/sync.md) | Ed25519-signed operations, hybrid logical clocks, version vectors, last-writer-wins merge, the device registry, revocation and key rotation (sync.md §8), key links. Known: a revoked device that obtains a remaining device's vault file can derive newer keys (sync.md §8.6). |
| Pairing and channels | [pairing.md](spec/pairing.md) | Noise `XXpsk3` for pairing, with a 32-byte one-time secret in a QR code or a typed code (60 s, once), and the user confirming the new device by name; Noise `IK` for sync sessions; handing over keys. Known and accepted: the channel's static key is kept in the clear in the vault file, so that a locked device can sync ([threat model](threat-model.md) §9). |
| Discovery | [lan.md](spec/lan.md), [ble.md](spec/ble.md) | Rotating 8-byte tags derived from the vault ID and the device's public key; keeping traffic on the local link (address checks, TTL 1). |
| Passkeys | [passkey.md](spec/passkey.md) | ES256 and EdDSA credentials; relying party ID checks; flags and the signature counter (always 0). |

### 2. Implementation of the above

| Crate | What it holds |
|---|---|
| `crates/zp-crypto` | Envelopes, KDFs, key types (the domains are part of the types), the signature-based key store, recovery key encoding |
| `crates/zp-vault` | The vault file (SQLite), key slots, items, sync state, revocation, recovery, export |
| `crates/zp-hwkey` | Windows Hello (the Android Keystore is in `apps/android`) |
| `crates/zp-pairing`, `crates/zp-drive` | Noise sessions, QR codes, pairing and sync drivers |
| `crates/zp-sync` | Operations, clocks, merging |
| `crates/zp-passkey`, `crates/zp-origin` | The authenticator; origin and relying party ID matching |
| `crates/zp-transport` | mDNS, TCP and BLE transports |

Fuzz targets exist for the envelope, item decoding and `otpauth://` parsing (`fuzz/`). CI runs each for ten minutes a week, and on pull requests that change them (`.github/workflows/fuzz.yml`).

### 3. Local attack surface

- **IPC between ZeroPass's programs** ([ipc.md](spec/ipc.md)): clients and the daemon check each other by the path of their executable in an administrator-only directory (no signature checks, [ADR-0015](adr/0015-releases-and-updates.md) §7); roles that limit requests; the vault daemon in a capability-less AppContainer; the key agent that brings Windows Hello signatures into it, sealed (ipc.md §13).
- **Process hardening** ([hardening.md](spec/hardening.md)) and the clipboard.
- **The browser extension and its native messaging bridge** ([extension.md](spec/extension.md)): origin matching, filling, saving, one-time codes, passkeys through WebAuthn interception.
- **The agent broker** ([broker.md](spec/broker.md)): an MCP server through which AI agents ask to be signed in, approved by the user, without receiving secrets.
- **Android** ([android.md](spec/android.md)): the isolated vault process, the Keystore, autofill and Credential Manager, the allowlist of browsers.

### 4. Build and release

Reproducible builds, artifact attestations, SBOMs and the release workflow ([ADR-0015](adr/0015-releases-and-updates.md), `.github/workflows/release.yml`); dependency policy (`deny.toml`, `scripts/check-offline-deps.sh`).

Distribution and updates ([ADR-0016](adr/0016-setup-and-update-checks.md), [update.md](spec/update.md)):

- `bins/zp-setup`: a setup exe that carries the package, starts itself again with administrator rights, unpacks into a folder under Program Files and runs the installer there. `packaging/windows/install-zeropass.ps1`: the one-line installation, which checks the setup's SHA-256 and attestation.
- `bins/zp-update`: the only networked program besides the sync daemon, without a vault. It reads `update.json` and its minisign signature (Ed25519, the owner's key, kept on the owner's PC) from the latest release over WinHTTP, offers only a newer version, and runs a downloaded setup after checking its size and SHA-256 while holding the file. `scripts/sign-update.ps1`: the owner's signing step.
- The [threat model](threat-model.md)'s boundary B10 (threat-model.md §4) and threat-model.md §5.11.

### Out of scope

- The non-goals of the [threat model](threat-model.md) (§7): malware with administrator rights or a compromised OS on an unlocked device, flaws in the hardware key stores or biometric sensors, coercion, physical side channels, quantum computers.
- macOS and iOS, which this version does not support.
- The accepted limitations of the [threat model](threat-model.md) (§9), unless they turn out to be worse than described there.

## Known open questions

From the [threat model](threat-model.md) §8, for the auditors' opinion:

- **Item 6**: an AI agent with a shell, running as the user, can use the command-line client while the vault is unlocked.
- **Item 8**: the master password's strength is checked only by length (at least 12 characters).
- **Item 9**: a recovery kit made on a phone cannot be used, as a phone's vault file cannot be copied out.

## Working with the code

- Build and test: `cargo test --workspace`; `npm test` in `apps/extension` and `apps/desktop`; the Android app as `apps/android/README.md` says. The Windows package: `scripts/package-windows.ps1`.
- Test vectors: crypto.md §10 (XChaCha20-Poly1305, Argon2id, HKDF, TOTP), and tests that flip bits and mismatch every AAD field.
- The commit to audit is chosen by the owner, for example the tag of the first beta.

## Findings

Please report them privately, as [SECURITY.md](../SECURITY.md) says. Fixes are tracked under P8-02 in the plan and released as `docs/release.md` §6 describes.
