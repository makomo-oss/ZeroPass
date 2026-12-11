//! ZeroPass update checks for Windows (ADR-0016, `docs/spec/update.md` §6).
//!
//! Reads the update information of the latest release of
//! github.com/makomo-oss/ZeroPass (`update.json`), checks its signature with
//! the owner's public key, and says whether it names a newer version than
//! the one installed; `install` downloads that version's setup, checks its
//! size and SHA-256 against the signed information, and runs it. The
//! desktop application runs `auto --json` when it opens.
//!
//! It opens no vault and talks to no daemon: what it reads from the network
//! is checked before anything is done with it, and all it can do is offer
//! a setup that the owner signed, which the user still has to accept.

#[cfg(windows)]
mod http;
mod info;
#[cfg(windows)]
mod install;
mod keys;
mod minisign;
mod settings;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::info::UpdateInfo;
use crate::settings::{Due, Settings};

/// Where the update information and its signature are, under the latest
/// release.
#[cfg(windows)]
const LATEST: &str = "/makomo-oss/ZeroPass/releases/latest/download";
/// A release's page, for its notes.
const RELEASE_PAGE: &str = "https://github.com/makomo-oss/ZeroPass/releases/tag";
const INFO_FILE: &str = "update.json";
const SIGNATURE_FILE: &str = "update.json.minisig";

#[derive(Parser)]
#[command(
    name = "zp-update",
    version,
    about = "Checks for a newer ZeroPass, and installs it when asked (docs/spec/update.md)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Checks now whether a newer ZeroPass has been released.
    Check {
        /// Prints one line of JSON.
        #[arg(long)]
        json: bool,
    },
    /// Checks as ZeroPass does when it opens: not if that is turned off, nor
    /// within 20 hours of the last check.
    Auto {
        /// Prints one line of JSON.
        #[arg(long)]
        json: bool,
    },
    /// Downloads the newer release's setup, checks it and runs it (Windows
    /// asks for administrator rights).
    Install,
    /// Shows, or changes, whether ZeroPass checks for updates when it opens.
    Settings {
        /// Turns the checks when ZeroPass opens on or off.
        #[arg(long, value_enum)]
        automatic: Option<Switch>,
        /// Prints one line of JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Switch {
    On,
    Off,
}

/// Where files of a release come from: the latest release on GitHub, or,
/// in tests, memory.
trait Source {
    /// The file `name` of the latest release, no longer than `limit`; `None`
    /// if there is no such file (no release yet).
    fn latest(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, String>;
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Found {
    /// A newer version, as its signed information describes it.
    Newer(UpdateInfo),
    /// Nothing newer.
    UpToDate,
    /// This build holds no key to check the information with.
    NoKey,
    /// No release has been published.
    NoRelease,
}

/// Checks the latest release (`docs/spec/update.md` §6.3).
fn check(
    source: &dyn Source,
    key: Option<&str>,
    installed: &semver::Version,
) -> Result<Found, String> {
    let Some(key) = key else {
        return Ok(Found::NoKey);
    };
    let key = minisign::PublicKey::parse(key)?;
    let Some(information) = source.latest(INFO_FILE, info::MAX_INFO)? else {
        return Ok(Found::NoRelease);
    };
    let signature = source
        .latest(SIGNATURE_FILE, minisign::MAX_SIGNATURE)?
        .ok_or("the latest release has no signature for its update information")?;
    let signature = String::from_utf8(signature).map_err(|_| "the signature is not text")?;
    minisign::verify(&key, &information, &signature)
        .map_err(|e| format!("the update information is not signed by the owner's key: {e}"))?;
    let found = info::parse(&information)?;
    if found.version > *installed {
        Ok(Found::Newer(found))
    } else {
        Ok(Found::UpToDate)
    }
}

/// Why a check could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Reason {
    NoKey,
    NoRelease,
}

/// What `check` and `auto` print (`docs/spec/update.md` §6.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
enum Report {
    Available {
        installed: String,
        version: String,
        notes: String,
    },
    UpToDate {
        installed: String,
    },
    Unavailable {
        installed: String,
        reason: Reason,
    },
    Off,
    Skipped,
    Error {
        installed: String,
        error: String,
    },
}

impl Report {
    fn of(result: Result<Found, String>, installed: &semver::Version) -> Report {
        let installed = installed.to_string();
        match result {
            Ok(Found::Newer(info)) => Report::Available {
                installed,
                notes: format!("{RELEASE_PAGE}/v{}", info.version),
                version: info.version.to_string(),
            },
            Ok(Found::UpToDate) => Report::UpToDate { installed },
            Ok(Found::NoKey) => Report::Unavailable {
                installed,
                reason: Reason::NoKey,
            },
            Ok(Found::NoRelease) => Report::Unavailable {
                installed,
                reason: Reason::NoRelease,
            },
            Err(error) => Report::Error { installed, error },
        }
    }

    fn text(&self) -> String {
        match self {
            Report::Available { installed, version, notes } => {
                format!("ZeroPass {version} is available (this is {installed}): {notes}\nInstall it with:  zp-update install")
            }
            Report::UpToDate { installed } => format!("ZeroPass {installed} is up to date."),
            Report::Unavailable { reason: Reason::NoKey, .. } => {
                "This build of ZeroPass cannot check for updates: it holds no key to check them with.".to_owned()
            }
            Report::Unavailable { reason: Reason::NoRelease, .. } => {
                "No release of ZeroPass with update information has been published yet.".to_owned()
            }
            Report::Off => "Checking for updates when ZeroPass opens is turned off.".to_owned(),
            Report::Skipped => "ZeroPass checked for updates less than 20 hours ago.".to_owned(),
            Report::Error { error, .. } => format!("ZeroPass cannot check for updates: {error}"),
        }
    }

    fn print(&self, json: bool) -> ExitCode {
        let line = if json {
            serde_json::to_string(self).unwrap_or_else(|_| r#"{"status":"error"}"#.to_owned())
        } else {
            self.text()
        };
        let _ = writeln!(io::stdout(), "{line}");
        if matches!(self, Report::Error { .. }) {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

/// What `settings --json` prints.
#[derive(Serialize)]
struct SettingsReport {
    automatic: bool,
    last_check: Option<u64>,
    installed: String,
}

/// `%LOCALAPPDATA%\ZeroPass\Update`: the settings and the downloaded setup.
fn update_dir() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .map(|dir| PathBuf::from(dir).join("ZeroPass").join("Update"))
        .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The latest release on GitHub.
#[cfg(windows)]
struct GitHub;

#[cfg(windows)]
impl Source for GitHub {
    fn latest(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, String> {
        let mut body = Vec::new();
        let status = http::get(&format!("{LATEST}/{name}"), limit as u64, &mut |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        })?;
        match status {
            200 => Ok(Some(body)),
            404 => Ok(None),
            other => Err(format!("GitHub answered {other} for {name}")),
        }
    }
}

/// Without WinHTTP: other systems have no setup to offer.
#[cfg(not(windows))]
struct GitHub;

#[cfg(not(windows))]
impl Source for GitHub {
    fn latest(&self, _: &str, _: usize) -> Result<Option<Vec<u8>>, String> {
        Err("zp-update checks for updates of ZeroPass for Windows only".to_owned())
    }
}

fn installed() -> semver::Version {
    semver::Version::parse(env!("CARGO_PKG_VERSION"))
        .unwrap_or_else(|_| semver::Version::new(0, 0, 0))
}

fn run(command: Command) -> ExitCode {
    let installed = installed();
    match command {
        Command::Check { json } => {
            Report::of(check(&GitHub, keys::PUBLIC_KEY, &installed), &installed).print(json)
        }
        Command::Auto { json } => {
            let path = match update_dir() {
                Ok(dir) => dir.join("settings.json"),
                Err(error) => {
                    return Report::Error {
                        installed: installed.to_string(),
                        error,
                    }
                    .print(json);
                }
            };
            let mut settings = Settings::load(&path);
            let now = now();
            match settings.due(now) {
                Due::Off => Report::Off.print(json),
                Due::Skipped => Report::Skipped.print(json),
                Due::Check => {
                    let report =
                        Report::of(check(&GitHub, keys::PUBLIC_KEY, &installed), &installed);
                    // Whatever came of it: the next automatic check waits.
                    settings.last_check = Some(now);
                    let _ = settings.save(&path);
                    report.print(json)
                }
            }
        }
        Command::Install => install_newer(&installed),
        Command::Settings { automatic, json } => {
            let path = match update_dir() {
                Ok(dir) => dir.join("settings.json"),
                Err(error) => {
                    let _ = writeln!(io::stderr(), "zp-update: {error}");
                    return ExitCode::FAILURE;
                }
            };
            let mut settings = Settings::load(&path);
            if let Some(switch) = automatic {
                settings.automatic = matches!(switch, Switch::On);
                if let Err(error) = settings.save(&path) {
                    let _ = writeln!(io::stderr(), "zp-update: cannot save the settings: {error}");
                    return ExitCode::FAILURE;
                }
            }
            let line = if json {
                serde_json::to_string(&SettingsReport {
                    automatic: settings.automatic,
                    last_check: settings.last_check,
                    installed: installed.to_string(),
                })
                .unwrap_or_default()
            } else {
                format!(
                    "Check for updates when ZeroPass opens: {}",
                    if settings.automatic { "on" } else { "off" }
                )
            };
            let _ = writeln!(io::stdout(), "{line}");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(windows)]
fn install_newer(installed: &semver::Version) -> ExitCode {
    let found = match check(&GitHub, keys::PUBLIC_KEY, installed) {
        Ok(Found::Newer(info)) => info,
        other => {
            let report = Report::of(other, installed);
            let _ = writeln!(io::stdout(), "{}", report.text());
            return if matches!(report, Report::UpToDate { .. }) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    };
    let version = found.version.clone();
    // Whoever reads this (the desktop application shows it as it is) learns
    // what did not happen, and why.
    let not_installed = |why: &str| {
        let _ = writeln!(
            io::stderr(),
            "zp-update: ZeroPass {version} was not installed: {why}"
        );
    };
    let dir = match update_dir() {
        Ok(dir) => dir,
        Err(error) => {
            not_installed(&error);
            return ExitCode::FAILURE;
        }
    };
    let _ = writeln!(io::stdout(), "Downloading ZeroPass {version}.");
    let setup = match install::download(&found, &dir) {
        Ok(setup) => setup,
        Err(error) => {
            not_installed(&error);
            return ExitCode::FAILURE;
        }
    };
    let _ = writeln!(
        io::stdout(),
        "Starting the setup. It asks Windows for administrator rights, then ends the programs of ZeroPass \
         (this one too) and installs ZeroPass {version}."
    );
    // The setup's exit codes: 0 installed, 1 failed (it showed why), 2 the
    // user did not give administrator rights.
    match install::run_checked(&found, &setup) {
        Ok(0) => {
            let _ = writeln!(io::stdout(), "ZeroPass {version} is installed.");
            ExitCode::SUCCESS
        }
        Ok(2) => {
            not_installed("Windows did not get administrator rights");
            ExitCode::from(2)
        }
        Ok(code) => {
            not_installed(&format!("the setup stopped with exit code {code}"));
            ExitCode::FAILURE
        }
        Err(error) => {
            not_installed(&error);
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn install_newer(_: &semver::Version) -> ExitCode {
    let _ = writeln!(io::stderr(), "zp-update: there is a setup for Windows only");
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    // It reads from the network: the same hardening as the sync daemon
    // (docs/spec/hardening.md).
    #[cfg(windows)]
    for failure in zp_sandbox::harden_network_process().failed() {
        let _ = writeln!(
            io::stderr(),
            "zp-update: warning: could not apply: {failure}"
        );
    }
    run(Cli::parse().command)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::HashMap;

    use super::*;

    // The reference implementation's test vectors (see minisign.rs): the
    // key, and its signature of update information for 0.1.0-beta.2.
    const KEY: &str = "RWRn2dUEPBo1Waufv3sc2/OUUdtLqCA+fRKS/qfGVXzhBYzUHQup5Smx";
    const SIGNATURE: &str = "untrusted comment: signature from minisign secret key\n\
        RURn2dUEPBo1WUDEgpfnJ2mMSm642HZwM7292+KYbAN9kcYAGmVmJc7RZPSe5JsZTfd11XCoB/V9X+L4KtXeh+MXu9qQTRXPiA0=\n\
        trusted comment: ZeroPass 0.1.0-beta.2\n\
        PaFJ6Vdrwe18l3g7pTyKJ89iFQpeNoYitNI48z1LGcYXZJBKBNHklYVBuY+fk3zmV9s3I6TM1QqqpvUNZD2MCQ==\n";
    const INFO: &str = "{\n  \"format\": 1,\n  \"version\": \"0.1.0-beta.2\",\n  \"windows-x64\": {\n    \
        \"file\": \"ZeroPass-0.1.0-beta.2-windows-x64-setup.exe\",\n    \"size\": 10485760,\n    \
        \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n  }\n}\n";

    struct Files(HashMap<&'static str, Vec<u8>>);

    impl Source for Files {
        fn latest(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, String> {
            match self.0.get(name) {
                Some(bytes) if bytes.len() > limit => Err("too large".to_owned()),
                Some(bytes) => Ok(Some(bytes.clone())),
                None => Ok(None),
            }
        }
    }

    fn release(info: &str, signature: Option<&str>) -> Files {
        let mut files = HashMap::new();
        files.insert(INFO_FILE, info.as_bytes().to_vec());
        if let Some(signature) = signature {
            files.insert(SIGNATURE_FILE, signature.as_bytes().to_vec());
        }
        Files(files)
    }

    fn version(text: &str) -> semver::Version {
        semver::Version::parse(text).unwrap()
    }

    #[test]
    fn offers_a_newer_signed_release() {
        let found = check(
            &release(INFO, Some(SIGNATURE)),
            Some(KEY),
            &version("0.1.0-beta.1"),
        )
        .unwrap();
        let Found::Newer(info) = found else {
            panic!("not offered: {found:?}")
        };
        assert_eq!(info.version, version("0.1.0-beta.2"));
        let report = Report::of(Ok(Found::Newer(info)), &version("0.1.0-beta.1"));
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"status":"available","installed":"0.1.0-beta.1","version":"0.1.0-beta.2","notes":"https://github.com/makomo-oss/ZeroPass/releases/tag/v0.1.0-beta.2"}"#
        );
    }

    #[test]
    fn offers_nothing_that_is_not_newer() {
        for installed in ["0.1.0-beta.2", "0.1.0", "1.0.0"] {
            assert_eq!(
                check(
                    &release(INFO, Some(SIGNATURE)),
                    Some(KEY),
                    &version(installed)
                )
                .unwrap(),
                Found::UpToDate
            );
        }
    }

    #[test]
    fn offers_nothing_unsigned_or_changed() {
        let old = version("0.0.1");
        assert!(
            check(&release(INFO, None), Some(KEY), &old)
                .unwrap_err()
                .contains("no signature")
        );
        let changed = INFO.replace("10485760", "10485761");
        assert!(
            check(&release(&changed, Some(SIGNATURE)), Some(KEY), &old)
                .unwrap_err()
                .contains("not signed")
        );
        let other_key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
        assert!(check(&release(INFO, Some(SIGNATURE)), Some(other_key), &old).is_err());
    }

    #[test]
    fn says_why_it_cannot_check() {
        let old = version("0.0.1");
        assert_eq!(
            check(&release(INFO, Some(SIGNATURE)), None, &old).unwrap(),
            Found::NoKey
        );
        assert_eq!(
            check(&Files(HashMap::new()), Some(KEY), &old).unwrap(),
            Found::NoRelease
        );
        let reports = [
            (
                Report::of(Ok(Found::UpToDate), &old),
                r#"{"status":"up-to-date","installed":"0.0.1"}"#,
            ),
            (
                Report::of(Ok(Found::NoKey), &old),
                r#"{"status":"unavailable","installed":"0.0.1","reason":"no-key"}"#,
            ),
            (
                Report::of(Ok(Found::NoRelease), &old),
                r#"{"status":"unavailable","installed":"0.0.1","reason":"no-release"}"#,
            ),
            (
                Report::of(Err("offline".to_owned()), &old),
                r#"{"status":"error","installed":"0.0.1","error":"offline"}"#,
            ),
            (Report::Off, r#"{"status":"off"}"#),
            (Report::Skipped, r#"{"status":"skipped"}"#),
        ];
        for (report, json) in reports {
            assert_eq!(serde_json::to_string(&report).unwrap(), json);
        }
    }

    #[test]
    fn the_arguments_are_as_specified() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        for arguments in [
            &["zp-update", "check"][..],
            &["zp-update", "check", "--json"],
            &["zp-update", "auto", "--json"],
            &["zp-update", "install"],
            &["zp-update", "settings"],
            &["zp-update", "settings", "--automatic", "off", "--json"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_ok(), "{arguments:?}");
        }
        assert!(Cli::try_parse_from(["zp-update", "settings", "--automatic", "maybe"]).is_err());
    }
}
