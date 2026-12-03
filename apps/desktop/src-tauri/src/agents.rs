//! The sign-in requests of AI agents (`docs/spec/broker.md` §6.2).
//!
//! A thread of this program asks the vault daemon every second for the
//! requests this device received (`AgentPending`): whether the window is
//! shown, hidden or minimized, and whether the vault is locked. Asking tells
//! the daemon that someone is there to answer, so the agent broker does not
//! start another copy of this application. When a request arrives, the
//! window comes to the front and the page shows the approval screen.
//!
//! What the page learns of a request is what the agent broker learns too: no
//! secret. An approval goes through the daemon's own check of the user
//! (Windows Hello, or the master password typed on the approval screen).

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Manager, UserAttentionType};
use zeroize::Zeroizing;
use zp_client::vaultd::Start;
use zp_ipc::proto::{self, AgentState, request, response};

use crate::AppState;
use crate::commands::{blocking, hex};
use crate::error::{CommandError, CommandResult};

/// How often the daemon is asked.
const EVERY: Duration = Duration::from_secs(1);

/// How many records of the audit log are read to tell how a request ended.
const OUTCOME_LOOKUP: u32 = 50;

/// A sign-in request as the page shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct AgentRequest {
    id: String,
    state: &'static str,
    origin: String,
    title: String,
    username: String,
    /// The name the agent gives itself: nobody checked it (§6.1).
    agent: String,
    remaining_ms: u64,
    /// Whether this device approved or denied it.
    decided_here: bool,
}

fn state_name(state: i32) -> &'static str {
    match AgentState::try_from(state) {
        Ok(AgentState::Pending) => "pending",
        Ok(AgentState::Approved) => "approved",
        Ok(AgentState::Used) => "used",
        Ok(AgentState::Denied) => "denied",
        Ok(AgentState::Expired) => "expired",
        Ok(AgentState::Cancelled) => "cancelled",
        Ok(AgentState::Revoked) => "revoked",
        _ => "unknown",
    }
}

impl AgentRequest {
    fn of(state: &proto::AgentRequestState, this_device: &[u8]) -> Self {
        Self {
            id: hex(&state.request_id),
            state: state_name(state.state),
            origin: state.origin.clone(),
            title: state.title.clone(),
            username: state.username.clone(),
            agent: state.agent.clone(),
            remaining_ms: state.remaining_ms,
            decided_here: state.decided_ms != 0
                && !this_device.is_empty()
                && state.decided_by == this_device,
        }
    }
}

/// What the watching thread last learned.
#[derive(Default)]
pub(crate) struct Watch {
    requests: Mutex<Vec<AgentRequest>>,
    /// The requests that already brought the window to the front.
    raised_for: Mutex<HashSet<String>>,
    /// This device's identifier, once known.
    device: Mutex<Vec<u8>>,
}

impl Watch {
    fn requests(&self) -> Vec<AgentRequest> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn device(&self) -> Vec<u8> {
        self.device
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Keeps `requests`; says whether one of them waits for an answer and
    /// had not brought the window to the front yet.
    fn keep(&self, requests: Vec<AgentRequest>) -> bool {
        let mut raised_for = self
            .raised_for
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut arrived = false;
        for request in &requests {
            if request.state == "pending" && raised_for.insert(request.id.clone()) {
                arrived = true;
            }
        }
        *self.requests.lock().unwrap_or_else(PoisonError::into_inner) = requests;
        arrived
    }
}

/// Asks the daemon, if it runs, for the requests this device received.
/// Never starts the daemon: without it there is no request.
fn ask(state: &AppState) -> Vec<AgentRequest> {
    if !state.daemon.vault().exists() {
        return Vec::new();
    }
    if state.agents.device().is_empty()
        && let Ok(response::Body::Status(status)) = state
            .daemon
            .call_with(Start::Never, request::Body::Status(proto::Status {}))
    {
        *state
            .agents
            .device
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = status.device_id;
    }
    let device = state.agents.device();
    match state.daemon.call_with(
        Start::Never,
        request::Body::AgentPending(proto::AgentPending {}),
    ) {
        Ok(response::Body::AgentRequestList(list)) => list
            .requests
            .iter()
            .map(|request| AgentRequest::of(request, &device))
            .collect(),
        _ => Vec::new(),
    }
}

/// Brings the window to the front for a request that arrived. Windows lets
/// a program in the background take the focus only sometimes: the window is
/// put on top for a moment, and its taskbar button flashes until it is
/// looked at.
fn raise(app: &AppHandle) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_always_on_top(true);
    let _ = window.set_always_on_top(false);
    let _ = window.set_focus();
    if !window.is_focused().unwrap_or(false) {
        let _ = window.request_user_attention(Some(UserAttentionType::Critical));
    }
}

/// Starts the thread that watches for requests, for as long as the
/// application runs.
pub(crate) fn watch(app: AppHandle) {
    let started = thread::Builder::new()
        .name("agent-requests".to_owned())
        .spawn(move || {
            loop {
                let state = app.state::<AppState>();
                let requests = ask(&state);
                if state.agents.keep(requests) {
                    raise(&app);
                }
                thread::sleep(EVERY);
            }
        });
    if let Err(error) = started {
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            format!("zeropass: cannot watch for sign-in requests: {error}\n").as_bytes(),
        );
    }
}

/// The application ends: what waits for an answer here is denied, as the
/// approval screen's default (§6.2). Otherwise the agent broker would find
/// nobody there and start the application again.
pub(crate) fn deny_waiting(state: &AppState) {
    for request in state.agents.requests() {
        if request.state != "pending" {
            continue;
        }
        let Ok(request_id) = parse_request(&request.id) else {
            continue;
        };
        let _ = state.daemon.call_with(
            Start::Never,
            request::Body::AgentDecide(proto::AgentDecide {
                request_id,
                approve: false,
                master_password: String::new(),
            }),
        );
    }
}

fn parse_request(id: &str) -> CommandResult<Vec<u8>> {
    let bytes = id.as_bytes();
    if bytes.len() != 32 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(CommandError::client("not a request identifier"));
    }
    (0..16)
        .map(|index| {
            u8::from_str_radix(&id[index * 2..index * 2 + 2], 16)
                .map_err(|_| CommandError::client("not a request identifier"))
        })
        .collect()
}

fn unexpected() -> CommandError {
    CommandError::client("the vault daemon gave an unexpected answer")
}

/// The requests this device received that wait for an answer, or were
/// approved and not used yet, as last asked (at most a second ago).
#[tauri::command]
pub(crate) fn agent_requests(state: tauri::State<'_, AppState>) -> Vec<AgentRequest> {
    state.agents.requests()
}

/// Approves or denies a request. An approval with `password` is checked
/// against the master password (a device without Windows Hello); without
/// it, the daemon asks Windows Hello through the key agent. Answers the
/// request as it is afterwards: it may have ended meanwhile.
#[tauri::command]
pub(crate) async fn agent_decide(
    app: AppHandle,
    request_id: String,
    approve: bool,
    password: Option<String>,
) -> CommandResult<AgentRequest> {
    let password = Zeroizing::new(password.unwrap_or_default());
    let id = parse_request(&request_id)?;
    blocking(app, move |state| {
        let decide = request::Body::AgentDecide(proto::AgentDecide {
            request_id: id,
            approve,
            master_password: password.as_str().to_owned(),
        });
        let reply = if approve && password.is_empty() {
            state
                .daemon
                .call_with_key_agent(Start::IfVaultExists, decide)?
        } else {
            state.daemon.call(decide)?
        };
        let response::Body::AgentRequestState(decided) = reply else {
            return Err(unexpected());
        };
        let device = state.agents.device();
        state.agents.keep(ask(state));
        Ok(AgentRequest::of(&decided, &device))
    })
    .await
}

/// How a request that left the list ended, from the audit log; nothing if
/// the vault is locked (the audit log is in it).
#[tauri::command]
pub(crate) async fn agent_outcome(
    app: AppHandle,
    request_id: String,
) -> CommandResult<Option<AgentRequest>> {
    blocking(app, move |state| {
        let log = request::Body::AgentLog(proto::AgentLog {
            limit: OUTCOME_LOOKUP,
        });
        let requests = match state.daemon.call_with(Start::Never, log) {
            Ok(response::Body::AgentRequestList(list)) => list.requests,
            Ok(_) => return Err(unexpected()),
            Err(_) => return Ok(None),
        };
        let device = state.agents.device();
        Ok(requests
            .iter()
            .map(|request| AgentRequest::of(request, &device))
            .find(|request| request.id == request_id))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: u8, state: AgentState) -> AgentRequest {
        AgentRequest::of(
            &proto::AgentRequestState {
                request_id: vec![id; 16],
                state: state as i32,
                origin: "https://github.com".into(),
                title: "GitHub".into(),
                username: "alice".into(),
                agent: "claude-code 2.1.0".into(),
                decided_ms: 1,
                decided_by: vec![7; 16],
                remaining_ms: 100_000,
                ..proto::AgentRequestState::default()
            },
            &[7; 16],
        )
    }

    #[test]
    fn a_waiting_request_raises_the_window_once() {
        let watch = Watch::default();
        assert!(!watch.keep(vec![request(1, AgentState::Approved)]));
        assert!(watch.keep(vec![request(2, AgentState::Pending)]));
        assert!(!watch.keep(vec![request(2, AgentState::Pending)]));
        assert!(!watch.keep(Vec::new()));
        assert!(watch.keep(vec![request(3, AgentState::Pending)]));
        assert_eq!(watch.requests().len(), 1);
    }

    #[test]
    fn a_request_is_shown_without_secrets_and_says_who_decided() {
        let shown = request(0xab, AgentState::Approved);
        assert_eq!(shown.id, "ab".repeat(16));
        assert_eq!(shown.state, "approved");
        assert!(shown.decided_here);
        assert!(!AgentRequest::of(&proto::AgentRequestState::default(), &[]).decided_here);
    }

    #[test]
    fn request_identifiers_are_parsed_strictly() {
        assert_eq!(parse_request(&"0f".repeat(16)).unwrap(), vec![0x0f; 16]);
        for wrong in [
            "",
            "0f",
            &"0g".repeat(16),
            &"0f".repeat(17),
            "ä".repeat(16).as_str(),
        ] {
            assert!(parse_request(wrong).is_err(), "{wrong}");
        }
    }
}
