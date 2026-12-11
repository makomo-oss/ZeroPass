//! Update checks (`docs/spec/update.md` §8).
//!
//! This application has no network connection of its own: it runs zp-update,
//! installed beside it, which asks GitHub for the update information of the
//! latest release and checks the owner's signature of it. Without zp-update
//! (a development build) nothing is checked.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

use crate::clipboard;
use crate::commands::blocking;
use crate::error::{CommandError, CommandResult};

/// What a check found, as zp-update says it (`docs/spec/update.md` §6.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub(crate) enum UpdateStatus {
    /// A newer version, whose update information the owner signed.
    Available {
        installed: String,
        version: String,
        notes: String,
    },
    UpToDate {
        installed: String,
    },
    /// This build cannot check (`no-key`), or nothing is published yet
    /// (`no-release`).
    Unavailable {
        installed: String,
        reason: String,
    },
    /// The user turned the checks when ZeroPass opens off.
    Off,
    /// The last check was less than 20 hours ago.
    Skipped,
    Error {
        installed: String,
        error: String,
    },
    /// Not asked: there is no zp-update beside this application, or the
    /// start-up time is being measured.
    NotChecked,
}

/// Whether ZeroPass checks for updates when it opens
/// (`zp-update settings --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UpdateSettings {
    automatic: bool,
    /// When it last checked, in seconds since 1970.
    last_check: Option<u64>,
    installed: String,
}

/// zp-update, beside this application, if it is there.
fn updater() -> Option<PathBuf> {
    let file = format!("zp-update{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::current_exe().ok()?.with_file_name(file);
    path.is_file().then_some(path)
}

/// Runs zp-update without a window, and collects what it says.
fn run(updater: &Path, arguments: &[&str]) -> CommandResult<Output> {
    let mut command = Command::new(updater);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .output()
        .map_err(|error| CommandError::client(format!("cannot run zp-update: {error}")))
}

/// The last line of text in `bytes` that is not empty.
fn last_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .map(str::to_owned)
}

/// What zp-update said when it failed: its error, or else what it printed.
fn said(stdout: &[u8], stderr: &[u8]) -> Option<String> {
    last_line(stderr)
        .map(|line| match line.strip_prefix("zp-update: ") {
            Some(error) => error.to_owned(),
            None => line,
        })
        .or_else(|| last_line(stdout))
}

fn failure(output: &Output) -> CommandError {
    CommandError::client(
        said(&output.stdout, &output.stderr)
            .unwrap_or_else(|| format!("zp-update stopped ({})", output.status)),
    )
}

/// The line of JSON that zp-update printed.
fn parse<T: DeserializeOwned>(stdout: &[u8]) -> Option<T> {
    serde_json::from_str(&last_line(stdout)?).ok()
}

/// Checks for a newer version: as ZeroPass does when it opens (`automatic`:
/// not if that is turned off, nor within 20 hours of the last check), or now.
#[tauri::command]
pub(crate) async fn update_check(app: AppHandle, automatic: bool) -> CommandResult<UpdateStatus> {
    blocking(app, move |state| {
        let Some(updater) = updater() else {
            return Ok(UpdateStatus::NotChecked);
        };
        if state.startup_report.is_some() {
            return Ok(UpdateStatus::NotChecked);
        }
        let output = run(
            &updater,
            &[if automatic { "auto" } else { "check" }, "--json"],
        )?;
        // A failed check is a status of its own; its exit code says no more.
        parse(&output.stdout).ok_or_else(|| failure(&output))
    })
    .await
}

/// Whether ZeroPass checks for updates when it opens, after turning that on
/// or off if `automatic` says so. `None` without zp-update.
#[tauri::command]
pub(crate) async fn update_settings(
    app: AppHandle,
    automatic: Option<bool>,
) -> CommandResult<Option<UpdateSettings>> {
    blocking(app, move |_| {
        let Some(updater) = updater() else {
            return Ok(None);
        };
        let mut arguments = vec!["settings", "--json"];
        if let Some(automatic) = automatic {
            arguments.extend(["--automatic", if automatic { "on" } else { "off" }]);
        }
        let output = run(&updater, &arguments)?;
        if !output.status.success() {
            return Err(failure(&output));
        }
        parse(&output.stdout)
            .map(Some)
            .ok_or_else(|| failure(&output))
    })
    .await
}

/// Updates ZeroPass: zp-update downloads the newer release's setup, checks it
/// against the signed update information and runs it. The setup asks for
/// administrator rights; its installer then ends the programs of ZeroPass,
/// this application too, and the setup offers to open the new version. So
/// this returns only when ZeroPass was not updated, with what zp-update said.
#[tauri::command]
pub(crate) async fn update_install(app: AppHandle) -> CommandResult<String> {
    blocking(app, move |_| {
        let updater = updater()
            .ok_or_else(|| CommandError::client("this build of ZeroPass has no zp-update"))?;
        // The installer ends this application without letting it tidy up:
        // a secret copied a moment ago must not stay on the clipboard.
        clipboard::clear_now();
        let output = run(&updater, &["install"])?;
        if output.status.success() {
            Ok(last_line(&output.stdout).unwrap_or_default())
        } else {
            Err(failure(&output))
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn reads_what_zp_update_prints() {
        let cases = [
            (
                r#"{"status":"available","installed":"0.1.0","version":"0.1.1","notes":"https://github.com/makomo-oss/ZeroPass/releases/tag/v0.1.1"}"#,
                UpdateStatus::Available {
                    installed: "0.1.0".to_owned(),
                    version: "0.1.1".to_owned(),
                    notes: "https://github.com/makomo-oss/ZeroPass/releases/tag/v0.1.1".to_owned(),
                },
            ),
            (
                r#"{"status":"up-to-date","installed":"0.1.1"}"#,
                UpdateStatus::UpToDate {
                    installed: "0.1.1".to_owned(),
                },
            ),
            (
                r#"{"status":"unavailable","installed":"0.1.1","reason":"no-key"}"#,
                UpdateStatus::Unavailable {
                    installed: "0.1.1".to_owned(),
                    reason: "no-key".to_owned(),
                },
            ),
            (r#"{"status":"off"}"#, UpdateStatus::Off),
            (r#"{"status":"skipped"}"#, UpdateStatus::Skipped),
            (
                r#"{"status":"error","installed":"0.1.1","error":"offline"}"#,
                UpdateStatus::Error {
                    installed: "0.1.1".to_owned(),
                    error: "offline".to_owned(),
                },
            ),
        ];
        for (line, status) in cases {
            // As zp-update prints it, with Windows line ends.
            let printed = format!("{line}\r\n");
            assert_eq!(
                parse::<UpdateStatus>(printed.as_bytes()),
                Some(status.clone())
            );
            // And as the page receives it: the same JSON.
            assert_eq!(serde_json::to_string(&status).unwrap(), line);
        }
        assert_eq!(
            serde_json::to_string(&UpdateStatus::NotChecked).unwrap(),
            r#"{"status":"not-checked"}"#
        );
        let settings: UpdateSettings =
            parse(br#"{"automatic":false,"last_check":null,"installed":"0.1.1"}"#).unwrap();
        assert!(!settings.automatic && settings.last_check.is_none());
    }

    #[test]
    fn refuses_what_is_not_its_json() {
        assert_eq!(parse::<UpdateStatus>(b""), None);
        assert_eq!(
            parse::<UpdateStatus>(b"Downloading ZeroPass 0.1.1.\n"),
            None
        );
        assert_eq!(parse::<UpdateStatus>(br#"{"status":"later"}"#), None);
    }

    #[test]
    fn says_what_zp_update_said() {
        assert_eq!(
            said(b"Downloading ZeroPass 0.1.1.\n", b"zp-update: ZeroPass 0.1.1 was not installed: Windows did not get administrator rights.\r\n"),
            Some("ZeroPass 0.1.1 was not installed: Windows did not get administrator rights.".to_owned())
        );
        // Without an error, the last line it printed.
        assert_eq!(
            said(b"This build of ZeroPass cannot check for updates.\n\n", b""),
            Some("This build of ZeroPass cannot check for updates.".to_owned())
        );
        assert_eq!(said(b"", b""), None);
    }
}
