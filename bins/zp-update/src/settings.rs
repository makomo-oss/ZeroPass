//! Whether ZeroPass checks for updates when it opens, and when it last did
//! (`docs/spec/update.md` §6.5). Kept per Windows user, outside the vault.

use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// How long after a check the next automatic one waits.
pub(crate) const INTERVAL_SECONDS: u64 = 20 * 60 * 60;

/// The settings, as `settings.json` holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Settings {
    /// Check when ZeroPass opens.
    pub(crate) automatic: bool,
    /// When the last check was made, in seconds since 1970 (UTC).
    pub(crate) last_check: Option<u64>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            automatic: true,
            last_check: None,
        }
    }
}

/// What an automatic check should do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Due {
    /// The user turned automatic checks off.
    Off,
    /// The last check was not long ago.
    Skipped,
    /// Check.
    Check,
}

impl Settings {
    /// Reads the settings. Without a file, or with one that cannot be read
    /// as settings, they are the defaults: checks are on.
    pub(crate) fn load(path: &Path) -> Settings {
        fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Writes the settings, replacing the file whole.
    pub(crate) fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_vec(self).map_err(io::Error::other)?;
        let temporary = path.with_extension("json.new");
        fs::write(&temporary, text)?;
        fs::rename(&temporary, path)
    }

    /// Whether an automatic check is due at `now` (seconds since 1970). If
    /// the clock went back since the last check, it is.
    pub(crate) fn due(&self, now: u64) -> Due {
        if !self.automatic {
            return Due::Off;
        }
        match self.last_check {
            Some(last) if last <= now && now - last < INTERVAL_SECONDS => Due::Skipped,
            _ => Due::Check,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn checks_are_on_until_turned_off() {
        let dir = std::env::temp_dir().join(format!("zp-update-settings-{}", std::process::id()));
        let path = dir.join("settings.json");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            Settings::load(&path),
            Settings {
                automatic: true,
                last_check: None
            }
        );
        let off = Settings {
            automatic: false,
            last_check: Some(1_765_400_000),
        };
        off.save(&path).unwrap();
        assert_eq!(Settings::load(&path), off);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            r#"{"automatic":false,"last_check":1765400000}"#
        );
        // What cannot be read counts as the defaults.
        fs::write(&path, "not json").unwrap();
        assert_eq!(Settings::load(&path), Settings::default());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checks_at_most_every_twenty_hours() {
        let now = 1_765_400_000;
        let never = Settings::default();
        assert_eq!(never.due(now), Due::Check);
        let recent = Settings {
            automatic: true,
            last_check: Some(now - INTERVAL_SECONDS + 1),
        };
        assert_eq!(recent.due(now), Due::Skipped);
        let old = Settings {
            automatic: true,
            last_check: Some(now - INTERVAL_SECONDS),
        };
        assert_eq!(old.due(now), Due::Check);
        // The clock went back.
        let future = Settings {
            automatic: true,
            last_check: Some(now + 60),
        };
        assert_eq!(future.due(now), Due::Check);
        let off = Settings {
            automatic: false,
            last_check: None,
        };
        assert_eq!(off.due(now), Due::Off);
    }
}
