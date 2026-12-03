//! ZeroPass Agent Broker (layer 3): the MCP server through which an AI agent
//! asks the user to let it sign in to a website, and never gets a secret
//! (`docs/spec/broker.md`).
//!
//! The agent's client (Claude Code, for example) starts this program and
//! speaks MCP with it over standard input and output. Each tool call becomes
//! a request to the vault daemon with the role of the agent broker, whose
//! answers have no place for a secret: logins without their passwords, and
//! the state of sign-in requests that the user answers on their own device.
//! The program has no network connection and holds no key (ADR-0004,
//! ADR-0013).

mod app;
mod daemon;
#[cfg(test)]
mod fake;
mod rpc;
mod server;
mod tools;

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

use app::{App, Desktop, NoApp};
use daemon::Connection;
use rpc::Output;
use server::Server;
use tools::Timing;

const USAGE: &str = "\
Usage: zp-broker [--no-app]

The MCP server of ZeroPass: an AI agent's client starts it and speaks MCP
with it over standard input and output. The vault is ZEROPASS_VAULT, or the
one in this user's ZeroPass directory.

  --no-app   Do not start the desktop application when nobody is there to
             approve a sign-in request or to unlock the vault (approve with
             `zp-cli agent` instead).
";

/// Writes a line of the broker's log: what was called and how it ended,
/// never what the agent sent (§3.1).
pub(crate) fn log(message: &str) {
    let _ = writeln!(io::stderr(), "zp-broker: {message}");
}

/// What the command line asks for.
enum Command {
    Serve { app: bool },
    Help,
    Version,
}

fn command() -> Result<Command, String> {
    let mut app = true;
    for arg in std::env::args_os().skip(1) {
        match arg.to_str() {
            Some("--no-app") => app = false,
            Some("--help" | "-h") => return Ok(Command::Help),
            Some("--version" | "-V") => return Ok(Command::Version),
            _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
        }
    }
    Ok(Command::Serve { app })
}

fn serve(app: bool) -> io::Result<()> {
    let vault = zp_client::vault_path_from_environment()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let app: Arc<dyn App> = if app {
        Arc::new(Desktop::new(vault.clone()))
    } else {
        Arc::new(NoApp)
    };
    let mut server = Server::new(
        Connection::new(vault),
        Output::new(io::stdout()),
        Timing::default(),
        app,
    );
    server.run(&mut io::stdin().lock())
}

fn main() -> ExitCode {
    let outcome = match command() {
        Ok(Command::Serve { app }) => serve(app),
        Ok(Command::Help) => io::stdout().write_all(USAGE.as_bytes()),
        Ok(Command::Version) => writeln!(io::stdout(), "zp-broker {}", env!("CARGO_PKG_VERSION")),
        Err(error) => {
            log(&error);
            let _ = io::stderr().write_all(USAGE.as_bytes());
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}
