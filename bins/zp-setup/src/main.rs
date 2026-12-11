//! ZeroPass setup for Windows (ADR-0016, `docs/spec/update.md` §3).
//!
//! A release's `ZeroPass-<version>-windows-x64-setup.exe`. It carries the
//! package, the files of the release's zip, and installs it with the
//! package's own `install.ps1`, which needs administrator rights. The setup
//! starts without them (its manifest says so) and asks Windows for them by
//! starting itself again; that copy unpacks the package into a new directory
//! under Program Files, which users cannot change, and runs the installer
//! from there. When it is done, the first copy offers to open ZeroPass,
//! without administrator rights.
//!
//! ```text
//! ZeroPass-<version>-windows-x64-setup.exe [--quiet] [--no-launch]
//! ZeroPass-<version>-windows-x64-setup.exe --extract <directory>
//! ```
//!
//! `--quiet` asks nothing and shows nothing (Windows still asks for the
//! rights); `--no-launch` does not offer to open ZeroPass; `--extract` only
//! writes the package's files into a directory, to check them. Exit codes:
//! 0 installed, 1 failed, 2 the user did not give administrator rights.

#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(windows)]
mod install;
#[cfg(test)]
mod pack;
mod payload;
#[cfg(windows)]
mod windows;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The package, packed by the build script: empty when the setup was built
/// without one (a build of the workspace, not of a release).
static PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload.bin"));

/// The exit codes (`docs/spec/update.md` §3.1).
const INSTALLED: u8 = 0;
const FAILED: u8 = 1;
#[cfg_attr(not(windows), allow(dead_code))]
const DECLINED: u8 = 2;

const USAGE: &str = "usage: ZeroPass-<version>-windows-x64-setup.exe [--quiet] [--no-launch]\n       \
                     ZeroPass-<version>-windows-x64-setup.exe --extract <directory>";

/// What the setup was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    /// Install, asking for administrator rights, then offer to open ZeroPass.
    Install { quiet: bool, launch: bool },
    /// Install with the rights this copy was started with (internal: the
    /// setup starts its copy with administrator rights so).
    Elevated { quiet: bool },
    /// Only write the package's files into a directory.
    Extract(PathBuf),
}

fn parse_arguments(arguments: impl IntoIterator<Item = OsString>) -> Result<Mode, String> {
    let mut quiet = false;
    let mut launch = true;
    let mut elevated = false;
    let mut extract = None;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--quiet") => quiet = true,
            Some("--no-launch") => launch = false,
            Some("--elevated") => elevated = true,
            Some("--extract") if extract.is_none() => {
                extract = Some(arguments.next().ok_or("--extract needs a directory")?);
            }
            _ => return Err(format!("unknown argument: {}", argument.to_string_lossy())),
        }
    }
    match extract {
        Some(_) if quiet || !launch || elevated => {
            Err("--extract takes no other option".to_owned())
        }
        Some(dir) => Ok(Mode::Extract(PathBuf::from(dir))),
        None if elevated => Ok(Mode::Elevated { quiet }),
        None => Ok(Mode::Install { quiet, launch }),
    }
}

/// The package, decompressed; read it with [`payload::parse`].
fn unpack() -> Result<Vec<u8>, String> {
    if PAYLOAD.is_empty() {
        return Err(
            "This setup holds no ZeroPass package: it was built without one. \
                    scripts\\package-windows.ps1 builds the setup of a release."
                .to_owned(),
        );
    }
    payload::inflate(PAYLOAD)
}

/// Tells the user what went wrong: in a message box, or quietly on the
/// standard error (if whoever started the setup reads it).
fn tell(quiet: bool, text: &str) {
    #[cfg(windows)]
    if !quiet {
        windows::report(text);
        return;
    }
    let _ = quiet;
    let _ = writeln!(io::stderr(), "zp-setup: {text}");
}

/// Writes the package's files into a directory that is empty or not there.
fn extract_only(dir: &Path) -> u8 {
    let extracted = unpack().and_then(|raw| {
        let files = payload::parse(&raw)?;
        payload::extract(&files, dir)
            .map_err(|e| format!("cannot write the files into {}: {e}", dir.display()))
    });
    match extracted {
        Ok(()) => INSTALLED,
        Err(error) => {
            tell(true, &error);
            FAILED
        }
    }
}

#[cfg(windows)]
fn run(mode: Mode) -> u8 {
    match mode {
        Mode::Install { quiet, launch } => install::install(quiet, launch),
        Mode::Elevated { quiet } => install::install_here(quiet, true),
        Mode::Extract(dir) => extract_only(&dir),
    }
}

#[cfg(not(windows))]
fn run(mode: Mode) -> u8 {
    match mode {
        Mode::Extract(dir) => extract_only(&dir),
        Mode::Install { .. } | Mode::Elevated { .. } => {
            tell(
                true,
                "ZeroPass setup installs on Windows only (--extract works anywhere).",
            );
            FAILED
        }
    }
}

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let quiet = arguments
        .iter()
        .any(|argument| argument == "--quiet" || argument == "--extract");
    let code = match parse_arguments(arguments) {
        Ok(mode) => run(mode),
        Err(error) => {
            tell(quiet, &format!("{error}\n\n{USAGE}"));
            FAILED
        }
    };
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn parse(arguments: &[&str]) -> Result<Mode, String> {
        parse_arguments(arguments.iter().map(OsString::from))
    }

    #[test]
    fn reads_the_arguments() {
        assert_eq!(
            parse(&[]).unwrap(),
            Mode::Install {
                quiet: false,
                launch: true
            }
        );
        assert_eq!(
            parse(&["--quiet"]).unwrap(),
            Mode::Install {
                quiet: true,
                launch: true
            }
        );
        assert_eq!(
            parse(&["--no-launch"]).unwrap(),
            Mode::Install {
                quiet: false,
                launch: false
            }
        );
        assert_eq!(
            parse(&["--elevated"]).unwrap(),
            Mode::Elevated { quiet: false }
        );
        assert_eq!(
            parse(&["--elevated", "--quiet"]).unwrap(),
            Mode::Elevated { quiet: true }
        );
        assert_eq!(
            parse(&["--extract", "out"]).unwrap(),
            Mode::Extract(PathBuf::from("out"))
        );
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        assert!(parse(&["/S"]).is_err());
        assert!(parse(&["--extract"]).is_err());
        assert!(parse(&["--extract", "a", "--extract", "b"]).is_err());
        assert!(parse(&["--extract", "out", "--quiet"]).is_err());
        assert!(parse(&["--elevated", "--extract", "out"]).is_err());
    }

    #[test]
    fn a_setup_built_without_a_package_says_so() {
        // The workspace's builds and tests carry no package.
        if PAYLOAD.is_empty() {
            assert!(unpack().unwrap_err().contains("holds no ZeroPass package"));
        }
    }
}
