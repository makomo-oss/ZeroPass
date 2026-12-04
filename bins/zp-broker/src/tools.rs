//! The four tools (`docs/spec/broker.md` §3.2–§3.6): what they take, what
//! they do with the vault daemon, and what they answer.
//!
//! Every answer is built here from fields the daemon gives the agent broker,
//! none of which is a secret, and from sentences written here: nothing the
//! daemon says in words reaches the agent.

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use zp_ipc::proto::{self, AgentState, ErrorCode, request, response};
use zp_origin::Origin;

use crate::app::App;
use crate::daemon::{Daemon, Failure};

/// How long `request_login` and `login_status` wait while the user has not
/// answered, or while ZeroPass signs in.
pub(crate) const WAIT: Duration = Duration::from_secs(45);
/// How often they ask the daemon meanwhile.
pub(crate) const POLL: Duration = Duration::from_millis(500);

/// How long the tools wait, and how often they ask.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timing {
    pub(crate) wait: Duration,
    pub(crate) poll: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            wait: WAIT,
            poll: POLL,
        }
    }
}

/// The definitions `tools/list` answers with.
pub(crate) fn definitions() -> Value {
    let url = json!({
        "type": "string",
        "description": "The address of the site's sign-in page, or its origin (https://example.com). The origin says which logins may be used; ZeroPass may open the page, if the login does not say where to sign in.",
    });
    let id = |what: &str| {
        json!({
            "type": "string",
            "pattern": "^[0-9a-f]{32}$",
            "description": what,
        })
    };
    let request_state = json!({
        "type": "object",
        "properties": {
            "request_id": { "type": "string" },
            "state": {
                "type": "string",
                "enum": ["pending", "approved", "signing_in", "signed_in", "failed", "used", "denied", "expired", "cancelled", "revoked"],
            },
            "failure": {
                "type": "string",
                "enum": ["no_form", "rejected", "needs_user", "not_sent", "left", "timeout"],
            },
            "site": { "type": "string" },
            "login_id": { "type": "string" },
            "expires_in_seconds": { "type": "integer" },
            "next_step": { "type": "string" },
        },
        "required": ["request_id", "state", "site", "login_id", "next_step"],
    });
    json!([
        {
            "name": "list_logins",
            "title": "List logins",
            "description": "List the user's logins for a website: their login_id, title, user name and how well each matches the site. Passwords are never given out.",
            "inputSchema": {
                "type": "object",
                "properties": { "url": url },
                "required": ["url"],
                "additionalProperties": false,
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string" },
                    "logins": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "login_id": { "type": "string" },
                                "title": { "type": "string" },
                                "username": { "type": "string" },
                                "match": { "type": "string", "enum": ["exact", "site"] },
                            },
                            "required": ["login_id", "title", "username", "match"],
                        },
                    },
                },
                "required": ["site", "logins"],
            },
            "annotations": {
                "title": "List logins",
                "readOnlyHint": true,
                "idempotentHint": true,
                "openWorldHint": false,
            },
        },
        {
            "name": "request_login",
            "title": "Request a sign-in",
            "description": "Ask the user to let ZeroPass sign you in to a website with one of their logins. The user answers on their own device. Once approved, open or reload the site's sign-in page in the browser with the ZeroPass extension and call login_status: ZeroPass opens the sign-in page in that tab, fills in the form, sends it and checks that it worked. Do not touch the tab until it is done. You never receive the password. Waits up to 45 seconds for the user's answer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": url,
                    "login_id": id("The login to use, from list_logins. May be left out when the site has a single login."),
                },
                "required": ["url"],
                "additionalProperties": false,
            },
            "outputSchema": request_state,
            "annotations": {
                "title": "Request a sign-in",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false,
            },
        },
        {
            "name": "login_status",
            "title": "Sign-in request status",
            "description": "The state of a sign-in request. While the user has not answered, or while ZeroPass signs in, waits up to 45 seconds for that to change.",
            "inputSchema": {
                "type": "object",
                "properties": { "request_id": id("The request, from request_login.") },
                "required": ["request_id"],
                "additionalProperties": false,
            },
            "outputSchema": request_state,
            "annotations": {
                "title": "Sign-in request status",
                "readOnlyHint": true,
                "idempotentHint": true,
                "openWorldHint": false,
            },
        },
        {
            "name": "cancel_login",
            "title": "Cancel a sign-in request",
            "description": "Take back a sign-in request that waits for the user, or that was approved and ZeroPass has not started to sign in for yet.",
            "inputSchema": {
                "type": "object",
                "properties": { "request_id": id("The request, from request_login.") },
                "required": ["request_id"],
                "additionalProperties": false,
            },
            "outputSchema": request_state,
            "annotations": {
                "title": "Cancel a sign-in request",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            },
        },
    ])
}

/// A tool call with its arguments read.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Call {
    ListLogins { url: String },
    RequestLogin { url: String, login: Option<Vec<u8>> },
    LoginStatus { request: Vec<u8> },
    CancelLogin { request: Vec<u8> },
}

impl Call {
    /// Reads the `params` of `tools/call`. The error is said to the client as
    /// invalid parameters (§3.6).
    pub(crate) fn read(params: &Value) -> Result<Self, String> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or("tools/call names a tool")?;
        let empty = Map::new();
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(arguments)) => arguments,
            Some(_) => return Err("the arguments are an object".to_owned()),
        };
        let allowed: &[&str] = match name {
            "list_logins" => &["url"],
            "request_login" => &["url", "login_id"],
            "login_status" | "cancel_login" => &["request_id"],
            _ => return Err(format!("there is no tool {name:?}")),
        };
        if let Some(unknown) = arguments
            .keys()
            .find(|key| !allowed.contains(&key.as_str()))
        {
            return Err(format!("{name} takes no argument {unknown:?}"));
        }
        let text = |key: &str| -> Result<Option<&str>, String> {
            match arguments.get(key) {
                None => Ok(None),
                Some(Value::String(text)) => Ok(Some(text)),
                Some(_) => Err(format!("{key} is a string")),
            }
        };
        let required = |key: &str| -> Result<&str, String> {
            text(key)?.ok_or_else(|| format!("{name} needs {key}"))
        };
        let identifier = |key: &str, value: &str| -> Result<Vec<u8>, String> {
            parse_id(value).ok_or_else(|| format!("{key} is 32 hexadecimal digits"))
        };
        Ok(match name {
            "list_logins" => Call::ListLogins {
                url: required("url")?.to_owned(),
            },
            "request_login" => Call::RequestLogin {
                url: required("url")?.to_owned(),
                login: text("login_id")?
                    .map(|login| identifier("login_id", login))
                    .transpose()?,
            },
            "login_status" => Call::LoginStatus {
                request: identifier("request_id", required("request_id")?)?,
            },
            _ => Call::CancelLogin {
                request: identifier("request_id", required("request_id")?)?,
            },
        })
    }

    /// The tool's name, for the log.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Call::ListLogins { .. } => "list_logins",
            Call::RequestLogin { .. } => "request_login",
            Call::LoginStatus { .. } => "login_status",
            Call::CancelLogin { .. } => "cancel_login",
        }
    }
}

/// An identifier as the agent writes it: 32 hexadecimal digits.
fn parse_id(text: &str) -> Option<Vec<u8>> {
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..16)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A failed tool call, as the agent is told (§3.6).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ToolError {
    pub(crate) kind: &'static str,
    pub(crate) message: String,
}

impl ToolError {
    fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// The result of a tool call, for `tools/call` to answer with: the same JSON
/// as structured content and as text.
pub(crate) fn tool_result(outcome: Result<Value, ToolError>) -> Value {
    match outcome {
        Ok(structured) => json!({
            "content": [{ "type": "text", "text": structured.to_string() }],
            "structuredContent": structured,
            "isError": false,
        }),
        Err(error) => json!({
            "content": [{ "type": "text", "text": format!("{}: {}", error.kind, error.message) }],
            "isError": true,
        }),
    }
}

/// Which tool made the request: the same daemon error means different
/// things to them.
#[derive(Clone, Copy, PartialEq)]
enum Asking {
    List,
    Request { named: bool },
    Existing,
}

fn tool_error(failure: Failure, asking: Asking) -> ToolError {
    let code = match &failure {
        Failure::NotRunning => {
            return ToolError::new(
                "not_running",
                "ZeroPass is not running on this computer. Ask the user to start ZeroPass and unlock it.",
            );
        }
        Failure::NoVault => {
            return ToolError::new("no_vault", "there is no ZeroPass vault on this computer.");
        }
        Failure::Broken(_) => None,
        Failure::Remote(error) => ErrorCode::try_from(error.code).ok(),
    };
    match (code, asking) {
        (Some(ErrorCode::NoVault), _) => {
            ToolError::new("no_vault", "there is no ZeroPass vault on this computer.")
        }
        (Some(ErrorCode::Locked), _) => ToolError::new(
            "locked",
            "ZeroPass is locked. Ask the user to unlock ZeroPass, then try again.",
        ),
        (Some(ErrorCode::InvalidInput), Asking::Request { named: false }) => ToolError::new(
            "choose_login",
            "several logins match this site. Call list_logins and pass the login_id of the one to use.",
        ),
        (Some(ErrorCode::InvalidInput), _) => ToolError::new(
            "invalid_url",
            "the url is not the address of a web page (https://, or http:// for a login saved with http).",
        ),
        (Some(ErrorCode::ItemNotFound), Asking::Existing) => ToolError::new(
            "unknown_request",
            "ZeroPass knows no sign-in request with this request_id; it may have been restarted. Ask again with request_login.",
        ),
        (Some(ErrorCode::ItemNotFound), _) => ToolError::new(
            "no_login",
            "no login of this site matches. Do not ask the user for a password; they can save the login in ZeroPass first.",
        ),
        (Some(ErrorCode::Busy), _) => ToolError::new(
            "busy",
            "another sign-in request waits for the user, or one ended without an approval less than a minute ago. Try again later.",
        ),
        (Some(ErrorCode::RateLimited), Asking::List) => ToolError::new(
            "rate_limited",
            "the logins of too many sites were listed in the last hour. Try again later.",
        ),
        (Some(ErrorCode::RateLimited), _) => ToolError::new(
            "rate_limited",
            "too many sign-in requests were made in the last hour. Try again later.",
        ),
        _ => {
            if let Failure::Remote(error) = &failure {
                crate::log(&format!("the vault daemon failed: {}", error.message));
            }
            ToolError::new("failed", "ZeroPass could not do this.")
        }
    }
}

fn unexpected() -> ToolError {
    crate::log("the vault daemon gave an unexpected answer");
    ToolError::new("failed", "ZeroPass could not do this.")
}

/// The origin of the page an agent names (`invalid_url` if it has none).
fn origin_of(url: &str) -> Result<Origin, ToolError> {
    Origin::of_url(url).map_err(|_| {
        ToolError::new(
            "invalid_url",
            "the url is not the address of a web page (https://, or http:// for a login saved with http).",
        )
    })
}

/// What the agent is to do next, by the state of its request (§3.4).
fn next_step(state: AgentState, site: &str, seconds: u64) -> String {
    match state {
        AgentState::Pending => "The user has not answered yet. Call login_status with this request_id to wait for the answer.".to_owned(),
        AgentState::Approved => format!(
            "Open or reload the sign-in page of {site} in the browser with the ZeroPass extension, then call login_status with this request_id. ZeroPass opens the sign-in page again in that tab, fills in the form, sends it and checks that it worked; do not touch the tab until it is done. ZeroPass must start within {seconds} seconds."
        ),
        AgentState::SigningIn => "ZeroPass is signing in. Do not touch the tab; call login_status with this request_id to wait until it is done.".to_owned(),
        AgentState::SignedIn => format!("You are signed in to {site}. Go on in the same tab."),
        AgentState::Failed => "ZeroPass could not sign in.".to_owned(),
        AgentState::Used => "ZeroPass filled in the sign-in form.".to_owned(),
        AgentState::Denied => "The user denied this request. Do not ask again; check with the user.".to_owned(),
        AgentState::Expired => "The request ran out of time. Tell the user before asking again.".to_owned(),
        AgentState::Cancelled => "The request was cancelled.".to_owned(),
        AgentState::Revoked => "The user took this request back, or locked ZeroPass. Do not ask again; check with the user.".to_owned(),
        AgentState::Unspecified => "ZeroPass could not tell the state of this request.".to_owned(),
    }
}

/// What the agent is to do after a failure, by its reason (§7.4).
fn failure_step(failure: &str) -> &'static str {
    match failure {
        "no_form" => {
            "ZeroPass found no sign-in form. Do not try again: ask the user to save the address of the site's sign-in page in this login in ZeroPass."
        }
        "needs_user" => {
            "Signing in needs a step ZeroPass cannot take (a code sent by email or SMS, a link, a passkey, another identity provider, or the user closed the prompt). Ask the user to finish signing in in that tab."
        }
        "not_sent" => {
            "ZeroPass found no way to send the sign-in form, and emptied what it filled in. Do not try again; tell the user."
        }
        "left" => "The tab was closed while ZeroPass signed in. Tell the user before asking again.",
        "timeout" => {
            "Signing in took too long, and ZeroPass emptied what it filled in. Do not try again; tell the user."
        }
        _ => {
            "The site did not accept the sign-in, and ZeroPass emptied what it filled in. Do not try again; tell the user."
        }
    }
}

fn failure_name(failure: &str) -> &'static str {
    match failure {
        "no_form" => "no_form",
        "needs_user" => "needs_user",
        "not_sent" => "not_sent",
        "left" => "left",
        "timeout" => "timeout",
        _ => "rejected",
    }
}

fn state_name(state: AgentState) -> &'static str {
    match state {
        AgentState::Pending => "pending",
        AgentState::Approved => "approved",
        AgentState::SigningIn => "signing_in",
        AgentState::SignedIn => "signed_in",
        AgentState::Failed => "failed",
        AgentState::Used => "used",
        AgentState::Denied => "denied",
        AgentState::Expired => "expired",
        AgentState::Cancelled => "cancelled",
        AgentState::Revoked => "revoked",
        AgentState::Unspecified => "unknown",
    }
}

/// A request's state, as the agent is told (§3.4).
fn request_state(state: &proto::AgentRequestState) -> Value {
    let current = state.state();
    let seconds = state.remaining_ms.div_ceil(1000);
    let mut told = json!({
        "request_id": hex(&state.request_id),
        "state": state_name(current),
        "site": state.origin,
        "login_id": hex(&state.item_id),
        "next_step": next_step(current, &state.origin, seconds),
    });
    if matches!(
        current,
        AgentState::Pending | AgentState::Approved | AgentState::SigningIn
    ) {
        told["expires_in_seconds"] = json!(seconds);
    }
    if current == AgentState::Failed {
        told["failure"] = json!(failure_name(&state.failure));
        told["next_step"] = json!(failure_step(&state.failure));
    }
    told
}

/// Sleeps for `period`, unless the call is cancelled meanwhile: `false`.
fn pause(period: Duration, cancelled: &AtomicBool) -> bool {
    let step = Duration::from_millis(20);
    let until = Instant::now() + period;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= until {
            return true;
        }
        thread::sleep(step.min(until - now));
    }
}

/// Runs the tool calls of one agent against the daemon.
pub(crate) struct Tools<'a, D: Daemon + ?Sized> {
    pub(crate) daemon: &'a D,
    pub(crate) timing: Timing,
    /// Started when nobody is there to approve or to unlock (§6.2).
    pub(crate) app: &'a dyn App,
    /// The name the agent's client gives itself (§6.1).
    pub(crate) agent: &'a str,
}

impl<D: Daemon + ?Sized> Tools<'_, D> {
    /// Runs `call`. `None` if it was cancelled while it waited: then it is not
    /// answered (§3.1).
    pub(crate) fn run(
        &self,
        call: &Call,
        cancelled: &AtomicBool,
    ) -> Option<Result<Value, ToolError>> {
        let started = Instant::now();
        let outcome = match call {
            Call::ListLogins { url } => self.list(url),
            Call::RequestLogin { url, login } => match self.request(url, login.as_deref()) {
                Ok(state) => return self.wait(state, false, started, cancelled),
                Err(error) => {
                    if error.kind == "locked" || error.kind == "not_running" {
                        self.call_for_unlock();
                    }
                    Err(error)
                }
            },
            Call::LoginStatus { request } => match self.status(request) {
                Ok(state) => return self.wait(state, true, started, cancelled),
                Err(error) => Err(error),
            },
            Call::CancelLogin { request } => self
                .ask(
                    request::Body::AgentCancel(proto::AgentCancel {
                        request_id: request.clone(),
                    }),
                    Asking::Existing,
                )
                .map(|state| request_state(&state)),
        };
        Some(outcome)
    }

    fn list(&self, url: &str) -> Result<Value, ToolError> {
        let origin = origin_of(url)?;
        let reply = self
            .daemon
            .call(request::Body::AgentLogins(proto::AgentLogins {
                origin: origin.to_string(),
            }))
            .map_err(|failure| tool_error(failure, Asking::List))?;
        let response::Body::AgentLoginList(list) = reply else {
            return Err(unexpected());
        };
        let logins: Vec<Value> = list
            .logins
            .iter()
            .map(|login| {
                json!({
                    "login_id": hex(&login.item_id),
                    "title": login.title,
                    "username": login.username,
                    "match": if login.exact { "exact" } else { "site" },
                })
            })
            .collect();
        Ok(json!({ "site": list.origin, "logins": logins }))
    }

    fn request(
        &self,
        url: &str,
        login: Option<&[u8]>,
    ) -> Result<proto::AgentRequestState, ToolError> {
        let origin = origin_of(url)?;
        self.ask(
            request::Body::AgentRequestLogin(proto::AgentRequestLogin {
                origin: origin.to_string(),
                item_id: login.map(<[u8]>::to_vec).unwrap_or_default(),
                agent: self.agent.to_owned(),
                page: url.to_owned(),
            }),
            Asking::Request {
                named: login.is_some(),
            },
        )
    }

    fn status(&self, request: &[u8]) -> Result<proto::AgentRequestState, ToolError> {
        self.ask(
            request::Body::AgentRequestStatus(proto::AgentRequestStatus {
                request_id: request.to_vec(),
            }),
            Asking::Existing,
        )
    }

    fn ask(
        &self,
        body: request::Body,
        asking: Asking,
    ) -> Result<proto::AgentRequestState, ToolError> {
        match self.daemon.call(body) {
            Ok(response::Body::AgentRequestState(state)) => Ok(state),
            Ok(_) => Err(unexpected()),
            Err(failure) => Err(tool_error(failure, asking)),
        }
    }

    /// The vault is locked, or its daemon not running: starts the desktop
    /// application for the user to start and unlock it, unless one is there
    /// already (§3.6).
    fn call_for_unlock(&self) {
        let there = matches!(
            self.daemon.call(request::Body::Status(proto::Status {})),
            Ok(response::Body::Status(status)) if status.agent_approver
        );
        if !there {
            self.app.start();
        }
    }

    /// Waits while the user has not answered, at most [`Timing::wait`] from
    /// `started`; with `signing_in`, also while ZeroPass is yet to sign in
    /// or signs in. With nobody there to answer, starts the desktop
    /// application (§6.2).
    fn wait(
        &self,
        mut state: proto::AgentRequestState,
        signing_in: bool,
        started: Instant,
        cancelled: &AtomicBool,
    ) -> Option<Result<Value, ToolError>> {
        let waits = |state: AgentState| match state {
            AgentState::Pending => true,
            AgentState::Approved | AgentState::SigningIn => signing_in,
            _ => false,
        };
        while waits(state.state()) && started.elapsed() < self.timing.wait {
            if state.state() == AgentState::Pending && !state.approver {
                self.app.start();
            }
            if !pause(self.timing.poll, cancelled) {
                return None;
            }
            state = match self.status(&state.request_id) {
                Ok(state) => state,
                Err(error) => return Some(Err(error)),
            };
        }
        Some(Ok(request_state(&state)))
    }
}

/// What a state is called in the log.
pub(crate) fn outcome_name(outcome: &Result<Value, ToolError>) -> String {
    match outcome {
        Ok(value) => match value.get("state").and_then(Value::as_str) {
            Some(state) => state.to_owned(),
            None => "ok".to_owned(),
        },
        Err(error) => error.kind.to_owned(),
    }
}

#[cfg(test)]
mod tests;
