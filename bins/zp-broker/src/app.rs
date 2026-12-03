//! Starting the desktop application when nobody is there to approve a
//! sign-in request or to unlock the vault (`docs/spec/broker.md` §3.6,
//! §6.2).

use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::log;

/// How long after starting the application it is not started again: it
/// takes a moment to come up and ask for the waiting requests.
const AGAIN_AFTER: Duration = Duration::from_secs(30);

/// The desktop application, as the broker starts it.
pub(crate) trait App: Send + Sync {
    /// Starts it, unless that was done a moment ago.
    fn start(&self);
}

/// The desktop application installed beside this program (`zeropass`), on
/// the vault this broker works with.
pub(crate) struct Desktop {
    vault: PathBuf,
    started: Mutex<Option<Instant>>,
}

impl Desktop {
    pub(crate) fn new(vault: PathBuf) -> Self {
        Self {
            vault,
            started: Mutex::new(None),
        }
    }
}

impl App for Desktop {
    fn start(&self) {
        let mut started = self.started.lock().unwrap_or_else(PoisonError::into_inner);
        if started.is_some_and(|at| at.elapsed() < AGAIN_AFTER) {
            return;
        }
        *started = Some(Instant::now());
        let program = match std::env::current_exe() {
            Ok(this) => this.with_file_name(format!("zeropass{}", std::env::consts::EXE_SUFFIX)),
            Err(error) => {
                log(&format!("cannot find the desktop application: {error}"));
                return;
            }
        };
        let mut command = Command::new(&program);
        command.arg("--vault").arg(&self.vault);
        // Detached, inheriting nothing: the application must not hold the
        // agent's pipes open, and outlives this broker. A job object the
        // agent's client keeps its servers in is left where it allows it.
        #[cfg(windows)]
        let outcome = zp_ipc::spawn_detached_out_of_job(&mut command);
        #[cfg(not(windows))]
        let outcome = zp_ipc::spawn_detached(&mut command);
        match outcome {
            Ok(()) => log("started the desktop application for the user"),
            Err(error) => log(&format!("cannot start the desktop application: {error}")),
        }
    }
}

/// Starts nothing (`--no-app`): where the user approves with `zp agent`.
pub(crate) struct NoApp;

impl App for NoApp {
    fn start(&self) {}
}
