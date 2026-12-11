//! Installing a newer release (`docs/spec/update.md` §6.4): its setup is
//! downloaded, checked against the signed update information while no other
//! program can change or remove it, and run while it is held so. The setup
//! asks Windows for administrator rights itself.
//!
//! The installer then stops the programs that run from the installation,
//! this one too: by then the setup runs with administrator rights, and
//! Windows lets no one change the file of a running program.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

use crate::http;
use crate::info::{UpdateInfo, hex};

/// Others may read the file, but not write or remove it.
const FILE_SHARE_READ: u32 = 0x1;

/// Downloads the setup that `info` names into `dir`, in place of any
/// downloaded before. Returns its path.
pub(crate) fn download(info: &UpdateInfo, dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    remove_downloads(dir);
    let path = dir.join(&info.file);
    let partial = dir.join(format!("{}.part", info.file));
    let downloaded = fetch(info, &partial).and_then(|()| {
        fs::rename(&partial, &path).map_err(|e| format!("cannot rename {}: {e}", partial.display()))
    });
    if let Err(error) = downloaded {
        let _ = fs::remove_file(&partial);
        return Err(error);
    }
    Ok(path)
}

fn fetch(info: &UpdateInfo, partial: &Path) -> Result<(), String> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(partial)
        .map_err(|e| format!("cannot create {}: {e}", partial.display()))?;
    let url = format!(
        "/makomo-oss/ZeroPass/releases/download/v{}/{}",
        info.version, info.file
    );
    let status = http::get(&url, info.size, &mut |chunk| {
        out.write_all(chunk)
            .map_err(|e| format!("cannot write {}: {e}", partial.display()))
    })?;
    if status != 200 {
        return Err(format!("GitHub answered {status} for {}", info.file));
    }
    out.sync_all()
        .map_err(|e| format!("cannot write {}: {e}", partial.display()))
}

/// Opens the setup so that no other program can change or remove it,
/// checks its size and SHA-256 against `info`, and runs it while it is held.
/// Returns the setup's exit code. The setup gets none of this program's
/// handles: whoever reads this program's output sees its end when it ends.
pub(crate) fn run_checked(info: &UpdateInfo, path: &Path) -> Result<i32, String> {
    let file = hold(path)?;
    check(&file, info)?;
    let status = Command::new(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run {}: {e}", path.display()))?;
    drop(file);
    Ok(status.code().unwrap_or(1))
}

fn hold(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))
}

fn check(mut file: &File, info: &UpdateInfo) -> Result<(), String> {
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| format!("cannot read the setup: {e}"))?;
        if read == 0 {
            break;
        }
        size = size.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    if size != info.size {
        return Err(format!(
            "the setup has {size} bytes, not the {} that the release names",
            info.size
        ));
    }
    let hash = hasher.finalize();
    if hash.as_slice() != info.sha256 {
        return Err(format!(
            "the setup is not the one that the release names (its SHA-256 is {}, not {})",
            hex(&hash),
            hex(&info.sha256)
        ));
    }
    Ok(())
}

/// Removes setups downloaded before, finished or not.
fn remove_downloads(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("ZeroPass-")
            && (name.ends_with("-windows-x64-setup.exe")
                || name.ends_with("-windows-x64-setup.exe.part"))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn temporary(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("zp-update-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn info_of(path: &Path) -> UpdateInfo {
        let bytes = fs::read(path).unwrap();
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&Sha256::digest(&bytes));
        UpdateInfo {
            version: semver::Version::new(9, 9, 9),
            file: "ZeroPass-9.9.9-windows-x64-setup.exe".to_owned(),
            size: bytes.len() as u64,
            sha256,
        }
    }

    /// A harmless program stands in for the setup: `whoami` only prints the
    /// user's name.
    fn stand_in(dir: &Path) -> std::path::PathBuf {
        let system = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap();
        let path = dir.join("ZeroPass-9.9.9-windows-x64-setup.exe");
        fs::copy(system.join(r"System32\whoami.exe"), &path).unwrap();
        path
    }

    #[test]
    fn runs_the_setup_that_the_release_names() {
        let dir = temporary("run");
        let path = stand_in(&dir);
        assert_eq!(run_checked(&info_of(&path), &path).unwrap(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn does_not_run_another_file() {
        let dir = temporary("other");
        let path = stand_in(&dir);
        let mut info = info_of(&path);
        info.sha256[0] ^= 1;
        assert!(
            run_checked(&info, &path)
                .unwrap_err()
                .contains("not the one")
        );
        let mut info = info_of(&path);
        info.size += 1;
        assert!(run_checked(&info, &path).unwrap_err().contains("bytes"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nobody_changes_or_removes_the_setup_while_it_is_held() {
        let dir = temporary("held");
        let path = stand_in(&dir);
        let held = hold(&path).unwrap();
        assert!(OpenOptions::new().write(true).open(&path).is_err());
        assert!(fs::remove_file(&path).is_err());
        assert!(fs::rename(&path, dir.join("moved.exe")).is_err());
        // Reading it, as Windows does to run it, is allowed.
        assert!(File::open(&path).is_ok());
        drop(held);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn removes_earlier_downloads_only() {
        let dir = temporary("clean");
        for name in [
            "ZeroPass-0.1.0-windows-x64-setup.exe",
            "ZeroPass-0.1.1-windows-x64-setup.exe.part",
            "settings.json",
        ] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        remove_downloads(&dir);
        let left: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["settings.json"]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
