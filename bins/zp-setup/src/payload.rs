//! The package that a setup carries (`docs/spec/update.md` §3.3).
//!
//! The build script packs the package directory into the program
//! ([`crate::pack`], which it includes with this module); the setup unpacks
//! it with this module.
//!
//! Unpacked, a payload is `ZPSETUP1`, then for each file the length of its
//! path (u16, little-endian), the path (UTF-8, parts separated by `/`), its
//! size (u64, little-endian) and its bytes, and at the end a path of length
//! 0. Files are in the byte order of their paths, without times or
//! attributes, so that the same package always gives the same payload. The
//! whole is compressed with raw DEFLATE (RFC 1951).

use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// The first bytes of an unpacked payload.
pub(crate) const MAGIC: &[u8; 8] = b"ZPSETUP1";
/// The most that the files of a package may hold together.
pub(crate) const MAX_TOTAL: u64 = 1 << 30;
/// The longest path, in bytes.
pub(crate) const MAX_PATH: usize = 260;
/// Room for the paths and sizes, beyond the files themselves, when
/// unpacking.
const MAX_HEADERS: usize = 16 << 20;
/// The file that names the version of the package.
pub(crate) const VERSION_FILE: &str = "VERSION";
/// The installer, which the setup runs.
pub(crate) const INSTALLER: &str = "install.ps1";
/// Names that Windows keeps for devices, whatever follows them after a dot.
const DEVICE_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// A file of an unpacked payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct File<'a> {
    /// Its path in the package, with `/` between the parts.
    pub(crate) path: &'a str,
    /// What it holds.
    pub(crate) data: &'a [u8],
}

/// Decompresses a payload. The result is read with [`parse`].
pub(crate) fn inflate(payload: &[u8]) -> Result<Vec<u8>, String> {
    let limit = usize::try_from(MAX_TOTAL)
        .unwrap_or(usize::MAX)
        .saturating_add(MAX_HEADERS);
    miniz_oxide::inflate::decompress_to_vec_with_limit(payload, limit)
        .map_err(|e| format!("the package in this setup is damaged ({:?})", e.status))
}

/// Reads the files of a decompressed payload, checking every path and the
/// order, the sizes and the files that every package holds.
pub(crate) fn parse(raw: &[u8]) -> Result<Vec<File<'_>>, String> {
    let mut rest = raw
        .strip_prefix(MAGIC.as_slice())
        .ok_or("the setup does not hold a ZeroPass package")?;
    let mut files: Vec<File<'_>> = Vec::new();
    let mut total: u64 = 0;
    loop {
        let length = usize::from(u16::from_le_bytes(take_array(&mut rest)?));
        if length == 0 {
            break;
        }
        if length > MAX_PATH {
            return Err(damaged("a path is too long"));
        }
        let path = std::str::from_utf8(take(&mut rest, length)?)
            .map_err(|_| damaged("a path is not UTF-8"))?;
        check_path(path).map_err(|e| damaged(&e))?;
        if let Some(last) = files.last()
            && last.path.as_bytes() >= path.as_bytes()
        {
            return Err(damaged("the files are not in order"));
        }
        let size = u64::from_le_bytes(take_array(&mut rest)?);
        total = total.saturating_add(size);
        if total > MAX_TOTAL {
            return Err(damaged("the files are too large"));
        }
        let size = usize::try_from(size).map_err(|_| damaged("a file is too large"))?;
        let data = take(&mut rest, size)?;
        files.push(File { path, data });
    }
    if !rest.is_empty() {
        return Err(damaged("something follows the last file"));
    }
    check_package(&files).map_err(|e| damaged(&e))?;
    Ok(files)
}

/// Checks that the files hold what every package holds: its version and
/// the installer.
pub(crate) fn check_package(files: &[File<'_>]) -> Result<(), String> {
    version(files)?;
    if !files.iter().any(|file| file.path == INSTALLER) {
        return Err(format!("the package has no {INSTALLER}"));
    }
    Ok(())
}

fn damaged(why: &str) -> String {
    format!("the package in this setup is damaged: {why}")
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8], String> {
    if rest.len() < count {
        return Err(damaged("it ends too early"));
    }
    let (head, tail) = rest.split_at(count);
    *rest = tail;
    Ok(head)
}

fn take_array<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], String> {
    let bytes = take(rest, N)?;
    let mut array = [0u8; N];
    array.copy_from_slice(bytes);
    Ok(array)
}

/// Checks a path of the package: relative, with `/` between parts that are
/// neither empty, `.` nor `..`, that hold no character Windows refuses in a
/// name, do not end with a dot or a space, and are not the name of a
/// device.
pub(crate) fn check_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("a path is empty".to_owned());
    }
    if path.len() > MAX_PATH {
        return Err(format!("{path} is longer than {MAX_PATH} bytes"));
    }
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!("{path} is not a plain relative path"));
        }
        if part
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        {
            return Err(format!(
                "{path} holds a character that Windows refuses in a name"
            ));
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Err(format!("{path} has a part that ends with a dot or a space"));
        }
        let stem = part.split('.').next().unwrap_or(part).trim_end();
        if DEVICE_NAMES
            .iter()
            .any(|device| stem.eq_ignore_ascii_case(device))
        {
            return Err(format!("{path} names a device"));
        }
    }
    Ok(())
}

/// The version that the package's `VERSION` file names.
pub(crate) fn version<'a>(files: &[File<'a>]) -> Result<&'a str, String> {
    let file = files
        .iter()
        .find(|file| file.path == VERSION_FILE)
        .ok_or("the package has no VERSION file")?;
    let version = std::str::from_utf8(file.data)
        .map_err(|_| "the VERSION file is not text")?
        .trim();
    let valid = !version.is_empty()
        && version.len() <= 64
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    if !valid {
        return Err("the VERSION file does not hold a version".to_owned());
    }
    Ok(version)
}

/// Writes the files under a directory, which must be empty or not exist.
pub(crate) fn extract(files: &[File<'_>], dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    if fs::read_dir(dir)?.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the directory is not empty",
        ));
    }
    for file in files {
        let target = file
            .path
            .split('/')
            .fold(dir.to_path_buf(), |path, part| path.join(part));
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)?;
        out.write_all(file.data)?;
        out.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::pack::{Entry, pack, read_package};

    fn entry(path: &str, data: &[u8]) -> Entry {
        Entry {
            path: path.to_owned(),
            data: data.to_vec(),
        }
    }

    fn package() -> Vec<Entry> {
        vec![
            entry("zp-cli.exe", b"MZ program"),
            entry("browser-extension/chrome/manifest.json", b"{}"),
            entry("VERSION", b"0.1.0-beta.1\r\n"),
            entry("install.ps1", b"Write-Host 'installing'"),
            entry("browser-extension/firefox/manifest.json", b"{ }"),
            entry("empty.txt", b""),
        ]
    }

    /// Builds a raw payload by hand, to test what `pack` would not write.
    fn raw(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut raw = MAGIC.to_vec();
        for (path, data) in files {
            raw.extend_from_slice(&u16::try_from(path.len()).unwrap().to_le_bytes());
            raw.extend_from_slice(path.as_bytes());
            raw.extend_from_slice(&u64::try_from(data.len()).unwrap().to_le_bytes());
            raw.extend_from_slice(data);
        }
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw
    }

    const REQUIRED: [(&str, &[u8]); 2] = [("VERSION", b"1.0.0"), ("install.ps1", b"")];

    #[test]
    fn packs_and_unpacks_the_same_files_in_order() {
        let packed = pack(package()).unwrap();
        let raw = inflate(&packed).unwrap();
        let files = parse(&raw).unwrap();
        let mut expected = package();
        expected.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        let paths: Vec<&str> = files.iter().map(|file| file.path).collect();
        let expected_paths: Vec<&str> = expected.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, expected_paths);
        for (file, entry) in files.iter().zip(&expected) {
            assert_eq!(file.data, entry.data.as_slice());
        }
        assert_eq!(version(&files).unwrap(), "0.1.0-beta.1");
    }

    #[test]
    fn the_same_package_gives_the_same_payload_whatever_the_order_it_was_read_in() {
        let mut reversed = package();
        reversed.reverse();
        assert_eq!(pack(package()).unwrap(), pack(reversed).unwrap());
    }

    #[test]
    fn the_format_is_as_specified() {
        let raw =
            inflate(&pack(vec![entry("install.ps1", b"x"), entry("VERSION", b"1.0.0")]).unwrap())
                .unwrap();
        assert_eq!(
            raw,
            self::raw(&[("VERSION", b"1.0.0"), ("install.ps1", b"x")])
        );
    }

    #[test]
    fn refuses_to_pack_a_package_without_its_version_or_with_bad_paths() {
        assert!(pack(vec![entry("install.ps1", b"")]).is_err());
        assert!(pack(vec![entry("VERSION", b"1.0.0")]).is_err());
        assert!(
            pack(vec![
                entry("VERSION", b"not a version!"),
                entry("install.ps1", b"")
            ])
            .is_err()
        );
        let mut twice = package();
        twice.push(entry("zp-cli.exe", b"again"));
        assert!(pack(twice).unwrap_err().contains("twice"));
        let mut escaping = package();
        escaping.push(entry("../outside", b""));
        assert!(pack(escaping).is_err());
    }

    #[test]
    fn refuses_what_is_not_a_payload_or_is_damaged() {
        assert!(inflate(b"\xff\xff\xff\xff").is_err());
        assert!(parse(b"").is_err());
        assert!(parse(b"ZPSETUP2\0\0").is_err());
        let good = raw(&REQUIRED);
        assert!(parse(&good).is_ok());
        // Cut short, anywhere.
        for end in MAGIC.len()..good.len() {
            assert!(parse(&good[..end]).is_err(), "cut at {end}");
        }
        // Something after the end.
        let mut longer = good.clone();
        longer.push(0);
        assert!(parse(&longer).is_err());
    }

    #[test]
    fn refuses_files_out_of_order_or_twice() {
        assert!(parse(&raw(&[("install.ps1", b""), ("VERSION", b"1.0.0")])).is_err());
        assert!(
            parse(&raw(&[
                ("VERSION", b"1.0.0"),
                ("VERSION", b"1.0.0"),
                ("install.ps1", b"")
            ]))
            .is_err()
        );
    }

    #[test]
    fn refuses_a_package_without_its_version_or_installer() {
        assert!(
            parse(&raw(&[("install.ps1", b"")]))
                .unwrap_err()
                .contains("VERSION")
        );
        assert!(
            parse(&raw(&[("VERSION", b"1.0.0")]))
                .unwrap_err()
                .contains(INSTALLER)
        );
        assert!(parse(&raw(&[("VERSION", b"1.0.0; rm"), ("install.ps1", b"")])).is_err());
    }

    #[test]
    fn refuses_a_size_beyond_the_end_or_the_limit() {
        let mut raw = MAGIC.to_vec();
        raw.extend_from_slice(&7u16.to_le_bytes());
        raw.extend_from_slice(b"VERSION");
        raw.extend_from_slice(&(MAX_TOTAL + 1).to_le_bytes());
        assert!(parse(&raw).unwrap_err().contains("too large"));
        let mut raw = MAGIC.to_vec();
        raw.extend_from_slice(&7u16.to_le_bytes());
        raw.extend_from_slice(b"VERSION");
        raw.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn checks_every_part_of_a_path() {
        for good in [
            "VERSION",
            "a/b/c.txt",
            "browser-extension/chrome/_locales/en/messages.json",
            "x..y",
        ] {
            assert!(check_path(good).is_ok(), "{good}");
        }
        let long = "a".repeat(MAX_PATH + 1);
        for bad in [
            "",
            "/abs",
            "a//b",
            "a/",
            "./a",
            "a/../b",
            "..",
            "a\\b",
            "c:x",
            "a*",
            "a?",
            "a\"",
            "a<",
            "a>",
            "a|",
            "tab\there",
            "nul\0",
            "dot.",
            "space ",
            "CON",
            "con.txt",
            "a/Nul",
            "lpt1.log",
            "COM9",
            long.as_str(),
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        // Names that only start like a device are fine.
        assert!(check_path("CONSOLE.txt").is_ok());
        assert!(check_path("com10").is_ok());
    }

    #[test]
    fn extracts_into_an_empty_directory_only() {
        let base = std::env::temp_dir().join(format!("zp-setup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let raw = inflate(&pack(package()).unwrap()).unwrap();
        let files = parse(&raw).unwrap();
        extract(&files, &base).unwrap();
        assert_eq!(
            fs::read(base.join("browser-extension/chrome/manifest.json")).unwrap(),
            b"{}"
        );
        assert_eq!(fs::read(base.join("empty.txt")).unwrap(), b"");
        // A package read back from the directory is the same package.
        let mut read = read_package(&base).unwrap();
        read.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        let mut expected = package();
        expected.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        assert_eq!(read, expected);
        // Not again over the files.
        assert!(extract(&files, &base).is_err());
        fs::remove_dir_all(&base).unwrap();
    }
}
