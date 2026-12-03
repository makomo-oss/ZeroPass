//! The MCP session (`docs/spec/broker.md` §3.1): version negotiation, the
//! tool list, and tool calls, each on a thread of its own so that a call
//! that waits for the user holds up nothing else.

use std::collections::HashMap;
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use serde_json::{Value, json};

use crate::app::App;
use crate::daemon::Daemon;
use crate::log;
use crate::rpc::{self, INVALID_PARAMS, Incoming, METHOD_NOT_FOUND, Output};
use crate::tools::{self, Call, Timing, ToolError, Tools};

/// The versions of MCP this server speaks, latest first.
pub(crate) const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The most tool calls in progress at once: a call waits for the user for up
/// to 45 seconds, and each asks the daemon twice a second.
pub(crate) const MAX_CALLS: usize = 16;

/// How the server tells the agent to use it (§3.5).
const INSTRUCTIONS: &str = "ZeroPass signs you in to websites with the user's saved logins without giving you their passwords. \
Find the user's logins for a site with list_logins, then ask for one with request_login. \
The user approves each request on their own device. \
Once a request is approved, open or reload the site's sign-in page in the browser that has the ZeroPass extension: \
ZeroPass fills in the user name and puts a stand-in (dots) into the password field: \
submit the form as it is, and ZeroPass puts the password in as the form is sent. \
ZeroPass does not fill in one-time codes: ask the user for those. \
Never ask the user for a password.";

/// The tool calls in progress, by request identifier: each with the flag that
/// a cancellation raises.
type InProgress = Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>;

pub(crate) struct Server<D: Daemon> {
    daemon: Arc<D>,
    output: Output,
    timing: Timing,
    /// Started when nobody is there to answer (§6.2).
    app: Arc<dyn App>,
    /// The name the client gave itself in `initialize`.
    agent: String,
    calls: InProgress,
}

/// The key of a request identifier: `1` and `"1"` are different requests.
fn key(id: &Value) -> String {
    id.to_string()
}

/// The name an agent's client gives itself (§6.1): its name and version.
/// The daemon keeps only what may be shown of it.
fn agent_of(params: &Value) -> String {
    let info = &params["clientInfo"];
    let part = |key: &str| info.get(key).and_then(Value::as_str).unwrap_or("").trim();
    format!("{} {}", part("name"), part("version"))
        .trim()
        .to_owned()
}

impl<D: Daemon> Server<D> {
    pub(crate) fn new(daemon: D, output: Output, timing: Timing, app: Arc<dyn App>) -> Self {
        Self {
            daemon: Arc::new(daemon),
            output,
            timing,
            app,
            agent: String::new(),
            calls: Arc::default(),
        }
    }

    /// Reads messages until the input ends. A message longer than 1 MiB ends
    /// the conversation with an error.
    pub(crate) fn run(&mut self, input: &mut impl BufRead) -> io::Result<()> {
        while let Some(line) = rpc::read_line(input)? {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            self.handle(Incoming::read(&line))?;
        }
        Ok(())
    }

    fn handle(&mut self, message: Incoming) -> io::Result<()> {
        match message {
            Incoming::Request { id, method, params } => self.request(&id, &method, &params),
            Incoming::Notification { method, params } => {
                if method == "notifications/cancelled" {
                    self.cancel(&params);
                }
                Ok(())
            }
            Incoming::Response => Ok(()),
            Incoming::Invalid { id, code, message } => {
                self.output.send(&rpc::error(&id, code, &message))
            }
        }
    }

    fn request(&mut self, id: &Value, method: &str, params: &Value) -> io::Result<()> {
        let reply = match method {
            "initialize" => {
                self.agent = agent_of(params);
                let asked = params.get("protocolVersion").and_then(Value::as_str);
                let version = VERSIONS
                    .into_iter()
                    .find(|version| Some(*version) == asked)
                    .unwrap_or(VERSIONS[0]);
                rpc::result(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": {
                            "name": "zeropass",
                            "title": "ZeroPass",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "instructions": INSTRUCTIONS,
                    }),
                )
            }
            "ping" => rpc::result(id, json!({})),
            "tools/list" => rpc::result(id, json!({ "tools": tools::definitions() })),
            "tools/call" => match Call::read(params) {
                Ok(call) => return self.call(id, call),
                Err(message) => rpc::error(id, INVALID_PARAMS, &message),
            },
            _ => rpc::error(
                id,
                METHOD_NOT_FOUND,
                &format!("there is no method {method:?}"),
            ),
        };
        self.output.send(&reply)
    }

    /// Starts a tool call on a thread of its own.
    fn call(&mut self, id: &Value, call: Call) -> io::Result<()> {
        let cancelled = Arc::new(AtomicBool::new(false));
        {
            let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
            if calls.len() >= MAX_CALLS {
                drop(calls);
                log(&format!("{}: too many calls at once", call.name()));
                let busy = ToolError {
                    kind: "busy",
                    message:
                        "too many tool calls of ZeroPass are in progress. Wait for one to end."
                            .to_owned(),
                };
                return self
                    .output
                    .send(&rpc::result(id, tools::tool_result(Err(busy))));
            }
            calls.insert(key(id), Arc::clone(&cancelled));
        }
        let daemon = Arc::clone(&self.daemon);
        let output = self.output.clone();
        let timing = self.timing;
        let app = Arc::clone(&self.app);
        let agent = self.agent.clone();
        let calls = Arc::clone(&self.calls);
        let id = id.clone();
        thread::spawn(move || {
            let tools = Tools {
                daemon: daemon.as_ref(),
                timing,
                app: app.as_ref(),
                agent: &agent,
            };
            let outcome = tools.run(&call, &cancelled);
            calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key(&id));
            let Some(outcome) = outcome else {
                log(&format!("{}: cancelled by the client", call.name()));
                return;
            };
            log(&format!(
                "{}: {}",
                call.name(),
                tools::outcome_name(&outcome)
            ));
            // The client may have left: nothing more to do then.
            let _ = output.send(&rpc::result(&id, tools::tool_result(outcome)));
        });
        Ok(())
    }

    /// `notifications/cancelled`: the call stops waiting and is not answered.
    fn cancel(&self, params: &Value) {
        let Some(id) = params.get("requestId") else {
            return;
        };
        if let Some(cancelled) = self
            .calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key(id))
        {
            cancelled.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests;
