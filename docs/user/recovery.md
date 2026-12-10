# Backup and recovery

ZeroPass has no server, so nobody else holds a copy of your vault, and nobody can reset your master password. If you lose every device of a vault, or forget its master password, only what you kept yourself brings it back. Set this up on the day you create your vault.

## What to keep

1. **A second device** in the vault ([User guide](guide.md#more-devices)). This is the easiest backup: if one device is lost or locked out, another still has everything.
2. **A recovery kit**: a recovery key of 55 characters, written on paper. Make it on a computer of the vault: **Settings > Recovery kit > Make a recovery kit** (or `zp-cli recovery-kit`). With a copy of that computer's vault file, it gets you back in when you forget the master password, lose Windows Hello or lose every device.
3. **A copy of the vault file** of the computer where you made the kit, taken after you made it ([Back up the vault file](#back-up-the-vault-file)). Take a new copy from time to time: what changed after a copy is not in it.
4. Optionally, **an encrypted export**: one file with every item, protected by a passphrase you choose (**Settings > Encrypted export**, or `zp-cli export <file>`). It opens with its passphrase alone, in any ZeroPass vault ([Restore from an encrypted export](#restore-from-an-encrypted-export)).

How the recovery kit works, and what follows from it:

- The kit lives in the vault file of the device where you made it: the vault's keys, locked with the recovery key. It is not synced to your other devices. **A recovery key opens copies of that device's vault file only, taken after the kit was made.**
- Making a new kit replaces the old one in that file: the old key no longer opens it. Copies of the file taken before still open with the old key: if you replace a kit because someone may have seen the old key, delete those copies too.
- Whoever has both the recovery key and a copy of the vault file can open everything in it. Keep the paper offline and apart from your devices and from the copies.
- **A phone cannot be the device of your recovery kit**: its vault file cannot be copied out (Android's backup is turned off for ZeroPass), so a kit made on the phone has nothing to open. If ZeroPass is only on your phone, you have no backup: add a computer to the vault, and make the kit and the copies there.

## Back up the vault file

On Windows:

1. Close the ZeroPass window.
2. In a terminal, run `zp-cli daemon stop`. It locks everything and stops ZeroPass's background programs. (The browser extension does not start them again; the desktop application does.)
3. Copy `%LOCALAPPDATA%\ZeroPass\Vault\vault.zpvault` to a USB drive or another safe place. If a file named `vault.zpvault-journal` lies next to it, ZeroPass did not stop cleanly last time: open ZeroPass, unlock it, close it, and do steps 2 and 3 again.
4. Open ZeroPass again.

The copy is encrypted like the vault itself. Still, keep it as safe as the device: someone who gets it can try to guess the master password offline (a long master password matters), and while near your other devices, can sync as this device and receive what changes later, encrypted ([Security](security.md#what-zeropass-does-not-protect-against)).

## When something goes wrong

### You forgot the master password of one device

If another device of the vault still opens, set this one up again from it. Each device has its own master password, so you choose a new one when it joins. ZeroPass syncs even while it is locked: leave this device near another one of the vault for a while first, so that its latest changes get there.

- **Windows**: close ZeroPass and run `zp-cli daemon stop`. Rename `%LOCALAPPDATA%\ZeroPass\Vault\vault.zpvault` (to `vault-forgotten.zpvault`, for example). Open ZeroPass, choose **Join a vault from another device instead**, and give this device a new name. Once it has joined and synced, revoke the entry with the old name on another device (**Devices > Revoke**), and delete the renamed file.
- **Android**: if you can still unlock the app, choose **Settings > Delete the vault on this phone**; if not, clear the app's storage in Android's settings (Apps > ZeroPass > Storage). Then join again, and revoke the phone's old entry on another device.

If this is your only device, use the recovery kit on its vault file ([Use the recovery kit](#use-the-recovery-kit)).

### You lost a device, or it was stolen

On another device of the vault, open **Devices** and choose **Revoke** on its row. ZeroPass replaces the vault's keys, so the lost device gets nothing new. What it already held stays readable to whoever has the device and can unlock it: if it was stolen, change the passwords of the accounts that matter. Then set up a replacement by joining.

If it was your only device, use the recovery kit ([Use the recovery kit](#use-the-recovery-kit)).

### Windows Hello was reset, or your phone's screen lock was removed

Your one-time codes and passkeys are locked with a key that Windows Hello (on Android, the Keystore with the screen lock) keeps. That key can be lost: when Windows Hello is removed or set up anew, Windows is reinstalled, the TPM is cleared, or the phone's screen lock is removed. Then this device can no longer open its one-time codes and passkeys. Its logins and notes still open with the master password.

- **If another device has them**, set this device up again from it: as in [You forgot the master password of one device](#you-forgot-the-master-password-of-one-device), after setting up Windows Hello (or a screen lock) again. **Get the keys** does not help here: it is for a device that never had these keys.
- **If no other device has them**, use the recovery kit on this computer's vault file ([Use the recovery kit](#use-the-recovery-kit)): it binds them to the new Windows Hello.

### You lost every device, or the vault file is damaged

You need the recovery kit and a copy of the vault file of the computer where you made it ([Use the recovery kit](#use-the-recovery-kit)), or an encrypted export and its passphrase ([Restore from an encrypted export](#restore-from-an-encrypted-export)).

## Use the recovery kit

1. Install ZeroPass, on the same computer or a new one. Set up Windows Hello first, so that your one-time codes and passkeys come back too.
2. With ZeroPass closed (if you opened it, close it and run `zp-cli daemon stop`), put the copy of the vault file at `%LOCALAPPDATA%\ZeroPass\Vault\vault.zpvault`, creating the folders if they are not there. To recover this computer's own vault file in place, keep a copy of it aside first.
3. In a terminal, run `zp-cli recover`. Enter the recovery key (upper or lower case, with or without the dashes; `O` counts as `0`, `I` and `L` as `1`) and a new master password, twice. A recovery key that does not belong to this vault file changes nothing. ZeroPass shows what came back:

   ```text
   recovered vault 3f2a…
     password: restored
     totp:    restored
     passkey: restored
   ```

   `NOT restored (no hardware key store on this device)` means Windows Hello is not set up. Those parts stay in the file: set up Windows Hello and run `zp-cli recover` again to get them back.
4. Open ZeroPass and unlock with the new master password.

What recovery changes:

- The recovered vault is a new device of the vault. Every device the vault had before is revoked in it, and the vault's keys are replaced. If some of your other devices still exist, they no longer sync with it: before you set each of them up again from the recovered one ([You forgot the master password of one device](#you-forgot-the-master-password-of-one-device)), move anything it holds that the copy did not (an encrypted export from it, imported into the recovered vault).
- The same recovery key keeps working with this file. If someone may have seen it, make a new kit (**Settings > Recovery kit > Make a new recovery kit**) and take a new copy of the file.

## Restore from an encrypted export

An encrypted export opens with its passphrase alone, in any vault:

1. Create a vault, or open the one to restore into.
2. **Settings > Import > Choose a file…**, pick the `.zpexport` file, enter its passphrase and choose **Import** (or `zp-cli import <file>`). Windows Hello may ask up to twice, for one-time codes and for passkeys.

An import adds new items: importing the same file twice gives two of each. An export cannot be revoked: it keeps revealing what the vault held when you made it, to whoever has the file and its passphrase. Delete old exports you no longer need.
