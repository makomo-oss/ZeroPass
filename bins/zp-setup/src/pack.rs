//! Packs a package directory into a setup's payload, in the format that
//! [`crate::payload`] reads (`docs/spec/update.md` §3.3, §3.4). The build
//! script uses it, and the tests.

use std::fs;
use std::path::Path;

use crate::payload::{File, MAGIC, MAX_TOTAL, check_package, check_path};

/// How hard the build compresses (miniz_oxide's levels go from 0 to 10).
const LEVEL: u8 = 9;

/// A file to pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Its path in the package, with `/` between the parts.
    pub(crate) path: String,
    /// What it holds.
    pub(crate) data: Vec<u8>,
}

/// Reads every file under a package directory, with its path relative to
/// that directory. Links are refused: a package holds files only.
pub(crate) fn read_package(root: &Path) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    read_directory(root, "", &mut entries)?;
    Ok(entries)
}

fn read_directory(dir: &Path, prefix: &str, entries: &mut Vec<Entry>) -> Result<(), String> {
    let listing = fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    for item in listing {
        let item = item.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        let path = item.path();
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| format!("{} is not named in Unicode", path.display()))?;
        let relative = format!("{prefix}{name}");
        let kind = item
            .file_type()
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if kind.is_dir() {
            read_directory(&path, &format!("{relative}/"), entries)?;
        } else if kind.is_file() {
            let data =
                fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            entries.push(Entry {
                path: relative,
                data,
            });
        } else {
            return Err(format!(
                "{} is neither a file nor a directory",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Packs files into a payload: checks them, puts them in order and
/// compresses the whole.
pub(crate) fn pack(mut entries: Vec<Entry>) -> Result<Vec<u8>, String> {
    entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC);
    let mut total: u64 = 0;
    for (index, entry) in entries.iter().enumerate() {
        check_path(&entry.path)?;
        if index > 0 && entries[index - 1].path == entry.path {
            return Err(format!("{} is in the package twice", entry.path));
        }
        let length =
            u16::try_from(entry.path.len()).map_err(|_| format!("{} is too long", entry.path))?;
        let size =
            u64::try_from(entry.data.len()).map_err(|_| format!("{} is too large", entry.path))?;
        total = total.saturating_add(size);
        if total > MAX_TOTAL {
            return Err(format!("the package holds more than {MAX_TOTAL} bytes"));
        }
        raw.extend_from_slice(&length.to_le_bytes());
        raw.extend_from_slice(entry.path.as_bytes());
        raw.extend_from_slice(&size.to_le_bytes());
        raw.extend_from_slice(&entry.data);
    }
    raw.extend_from_slice(&0u16.to_le_bytes());
    let files: Vec<File<'_>> = entries
        .iter()
        .map(|entry| File {
            path: &entry.path,
            data: &entry.data,
        })
        .collect();
    check_package(&files)?;
    Ok(miniz_oxide::deflate::compress_to_vec(&raw, LEVEL))
}
