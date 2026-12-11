//! Packs the package into the setup, and gives the setup its icon, manifest
//! and version information (`docs/spec/update.md` §3.3, §3.4).
//!
//! The package is the directory that the environment variable
//! `ZEROPASS_SETUP_PACKAGE` names (`scripts/package-windows.ps1` sets it).
//! Without it, the setup carries nothing and says so when it runs: the
//! workspace builds and tests without a package.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
#[path = "src/payload.rs"]
mod payload;

#[path = "src/pack.rs"]
mod pack;

/// The variable that names the package directory.
const PACKAGE: &str = "ZEROPASS_SETUP_PACKAGE";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    println!("cargo:rerun-if-env-changed={PACKAGE}");
    for file in [
        "build.rs",
        "src/payload.rs",
        "src/pack.rs",
        "setup.manifest",
    ] {
        println!("cargo:rerun-if-changed={file}");
    }
    let payload = match env::var_os(PACKAGE).filter(|dir| !dir.is_empty()) {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            println!("cargo:rerun-if-changed={}", dir.display());
            let entries = pack::read_package(&dir).unwrap_or_else(|e| panic!("{PACKAGE}: {e}"));
            pack::pack(entries).unwrap_or_else(|e| panic!("{PACKAGE}: {e}"))
        }
        None => Vec::new(),
    };
    fs::write(out.join("payload.bin"), payload).expect("cannot write the payload");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        resources(&out);
    }
}

/// Compiles the resources: written out here, so that they name the version
/// and the files by their full paths.
fn resources(out: &Path) {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let icon = manifest_dir.join("../../apps/desktop/src-tauri/icons/icon.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    let manifest = manifest_dir.join("setup.manifest");
    let version = env::var("CARGO_PKG_VERSION").expect("Cargo sets CARGO_PKG_VERSION");
    let numbers: Vec<u16> = version
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|part| part.parse().unwrap_or(0))
        .chain(std::iter::repeat(0))
        .take(4)
        .collect();
    let numeric = format!(
        "{},{},{},{}",
        numbers[0], numbers[1], numbers[2], numbers[3]
    );
    let script = format!(
        r#"#pragma code_page(65001)
1 ICON "{icon}"
1 24 "{manifest}"
1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "ZeroPass contributors"
      VALUE "FileDescription", "ZeroPass setup"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "zp-setup"
      VALUE "LegalCopyright", "GPL-3.0-only"
      VALUE "OriginalFilename", "zp-setup.exe"
      VALUE "ProductName", "ZeroPass"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        icon = rc_path(&icon),
        manifest = rc_path(&manifest),
    );
    let rc = out.join("setup.rc");
    fs::write(&rc, script).expect("cannot write the resource script");
    embed_resource::compile(&rc, embed_resource::NONE)
        .manifest_required()
        .unwrap_or_else(|e| panic!("{e}"));
}

/// A path as a string of a resource script, whose backslashes escape.
fn rc_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}
