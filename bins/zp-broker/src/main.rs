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

mod daemon;
#[cfg(test)]
mod fake;
mod rpc;
mod server;
mod tools;

use std::io::{self, Write};
use std::process::ExitCode;

use daemon::Connection;
use rpc::Output;
use server::Server;
use tools::Timing;

/// Writes a line of the broker's log: what was called and how it ended,
/// never what the agent sent (§3.1).
pub(crate) fn log(message: &str) {
    let _ = writeln!(io::stderr(), "zp-broker: {message}");
}

fn run() -> io::Result<()> {
    let vault = zp_client::vault_path_from_environment()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut server = Server::new(
        Connection::new(vault),
        Output::new(io::stdout()),
        Timing::default(),
    );
    server.run(&mut io::stdin().lock())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}
