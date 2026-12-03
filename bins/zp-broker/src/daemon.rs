//! The vault daemon, spoken to with the role of the agent broker: nothing it
//! answers that role holds a secret (`docs/spec/broker.md` §9.3).

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use zp_client::KeyStoreChoice;
use zp_client::vaultd::{self, Start};
use zp_ipc::proto::{self, request, response};
use zp_ipc::{Client, IpcError};

use crate::log;

/// Why a request to the vault daemon got no answer of its own.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Failure {
    /// The daemon is not running, and there is a vault for it to serve.
    NotRunning,
    /// There is no vault on this computer, nor a daemon.
    NoVault,
    /// The daemon answered with this error.
    Remote(proto::Error),
    /// The connection failed otherwise. Said in the broker's log only.
    Broken(String),
}

/// What makes the requests: the daemon itself, or a stand-in in tests.
pub(crate) trait Daemon: Send + Sync + 'static {
    /// Makes one request and waits for its answer.
    fn call(&self, body: request::Body) -> Result<response::Body, Failure>;
}

/// The daemon of the vault at `vault`, reached when first needed and again
/// after it restarts. The daemon is never started from here: what the agent
/// asks for needs the user anyway, who starts ZeroPass (§3.6).
pub(crate) struct Connection {
    vault: PathBuf,
    client: Mutex<Option<Client>>,
}

impl Connection {
    pub(crate) fn new(vault: PathBuf) -> Self {
        Self {
            vault,
            client: Mutex::new(None),
        }
    }

    fn connect(&self) -> Result<Client, Failure> {
        match vaultd::connect(&self.vault, KeyStoreChoice::Platform, Start::Never) {
            Ok(Some(client)) => Ok(client),
            Ok(None) if self.vault.exists() => Err(Failure::NotRunning),
            Ok(None) => Err(Failure::NoVault),
            Err(error) => {
                log(&format!("cannot reach the vault daemon: {error}"));
                Err(Failure::Broken(error.to_string()))
            }
        }
    }
}

impl Daemon for Connection {
    fn call(&self, body: request::Body) -> Result<response::Body, Failure> {
        let mut held = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        for attempt in 0..2 {
            let client = match held.as_mut() {
                Some(client) => client,
                None => held.insert(self.connect()?),
            };
            match client.call(body.clone()) {
                Ok(reply) => return Ok(reply),
                Err(IpcError::Remote(error)) => return Err(Failure::Remote(error)),
                // The daemon stopped or restarted: every request of the
                // broker may be made again.
                Err(IpcError::Io(_) | IpcError::Protocol(_)) if attempt == 0 => *held = None,
                Err(error) => {
                    *held = None;
                    log(&format!("the vault daemon cannot be reached: {error}"));
                    return Err(Failure::Broken(error.to_string()));
                }
            }
        }
        Err(Failure::NotRunning)
    }
}
