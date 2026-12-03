//! What the daemon does for the agent broker (`docs/spec/broker.md`): the
//! sign-in requests of AI agents, the grants the user gives them, and their
//! records in the audit log.
//!
//! A grant lives here, in this process's memory, and nowhere else: the
//! records in the vault say what happened and grant nothing (ADR-0014).
//! Nothing done for an agent counts as the user's activity: the vault is used
//! quietly, and locks itself as if the agent were not there (§5.4).

use std::collections::VecDeque;

use zp_crypto::{DomainId, ItemId, Password};
use zp_ipc::proto::{self, ErrorCode, response};
use zp_origin::{Match, Origin};
use zp_vault::model::{AgentRequest, AgentState, Content};
use zp_vault::{Clock, Vault, VaultError};

use crate::convert::{self, vault_error};
use crate::service::{Reply, log};

/// How long a request waits for the user's answer.
pub(crate) const ANSWER_MS: u64 = 2 * 60 * 1000;
/// How long an approval may wait to be used.
pub(crate) const GRANT_MS: u64 = 2 * 60 * 1000;
/// How long no new request is taken after one ended without an approval.
pub(crate) const COOL_DOWN_MS: u64 = 60 * 1000;
/// The window of the hourly limits.
const HOUR_MS: u64 = 60 * 60 * 1000;
/// How many requests may be made in an hour.
pub(crate) const REQUESTS_PER_HOUR: usize = 10;
/// How many sites may be listed in an hour.
pub(crate) const SITES_PER_HOUR: usize = 20;
/// How recently a user interface must have asked for the waiting requests
/// to count as showing them.
const APPROVER_MS: u64 = 3000;
/// The longest name an agent may give itself, in characters.
const AGENT_NAME_CHARS: usize = 48;
/// How many ended requests are kept, for their state to be asked for.
const ENDED_KEPT: usize = 64;

/// The name an agent gives itself, as it may be shown (§6.1): ASCII letters,
/// digits, spaces and a few signs, at most 48 of them; `unknown` if nothing
/// is left.
pub(crate) fn agent_name(name: &str) -> String {
    let kept: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " .-_/()@+".contains(*c))
        .collect();
    let kept: String = kept.trim().chars().take(AGENT_NAME_CHARS).collect();
    let kept = kept.trim_end();
    if kept.is_empty() {
        "unknown".to_owned()
    } else {
        kept.to_owned()
    }
}

/// The origin an agent names, from a URL or an origin (`invalid_url`).
fn origin_of(text: &str) -> Result<Origin, proto::Error> {
    Origin::of_url(text)
        .map_err(|error| proto::Error::new(ErrorCode::InvalidInput, error.to_string()))
}

/// Where the hourly limit of listed sites counts an origin: its registrable
/// domain, or its host where it has none.
fn site_of(origin: &Origin) -> String {
    origin
        .site()
        .map_or_else(|| origin.host().to_owned(), str::to_owned)
}

fn busy(message: impl Into<String>) -> proto::Error {
    proto::Error::new(ErrorCode::Busy, message)
}

fn rate_limited(message: impl Into<String>) -> proto::Error {
    proto::Error::new(ErrorCode::RateLimited, message)
}

fn no_login() -> proto::Error {
    // Whether the identifier names a login of another site is not said.
    proto::Error::new(
        ErrorCode::ItemNotFound,
        "no login of this site has that identifier",
    )
}

fn unknown_request() -> proto::Error {
    proto::Error::new(
        ErrorCode::ItemNotFound,
        "this daemon received no sign-in request with that identifier",
    )
}

/// Forgets the times that are an hour old.
fn prune(times: &mut VecDeque<u64>, now: u64) {
    while times
        .front()
        .is_some_and(|time| now.saturating_sub(*time) >= HOUR_MS)
    {
        times.pop_front();
    }
}

/// A login of the site an agent names. No secrets.
struct Candidate {
    id: ItemId,
    title: String,
    username: String,
    level: Match,
}

/// The logins that match `origin`, best first: exact matches, then by
/// title. Read quietly.
fn candidates(vault: &mut Vault, origin: &Origin) -> Result<Vec<Candidate>, proto::Error> {
    let items = vault
        .quietly(|vault| vault.list::<Password>())
        .map_err(vault_error)?;
    let mut found: Vec<Candidate> = items
        .into_iter()
        .filter_map(|(id, content)| match content {
            Content::Login(login) => {
                let level = origin.best_match(login.urls.iter().map(String::as_str))?;
                Some(Candidate {
                    id,
                    title: login.title.clone(),
                    username: login.username.clone(),
                    level,
                })
            }
            _ => None,
        })
        .collect();
    found.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.username.cmp(&b.username))
    });
    Ok(found)
}

/// A sign-in request, as this daemon holds it.
struct Request {
    /// The item of its record in the audit log.
    id: ItemId,
    /// Its record, as it stands.
    record: AgentRequest,
    /// Whether the record changed since it was last written: the password
    /// domain was locked when it did.
    unwritten: bool,
}

impl Request {
    fn state(&self) -> AgentState {
        self.record.state()
    }

    /// Until when it may be answered (waiting) or used (approved).
    fn deadline(&self) -> Option<u64> {
        match self.state() {
            AgentState::Pending => Some(self.record.requested_ms.saturating_add(ANSWER_MS)),
            AgentState::Approved => Some(self.record.decided_ms.saturating_add(GRANT_MS)),
            _ => None,
        }
    }

    fn end(&mut self, state: AgentState, now: u64) {
        self.record.state = state as i32;
        self.record.ended_ms = now;
        self.unwritten = true;
    }
}

/// The sign-in requests of AI agents that this daemon received, and the
/// limits on making more (§5.2).
pub(crate) struct Agents {
    clock: Clock,
    /// Every request still open, and the latest that ended.
    requests: Vec<Request>,
    /// When requests were made, over the last hour.
    made: VecDeque<u64>,
    /// The sites listed over the last hour, each once, with when it was
    /// first listed.
    listed: VecDeque<(u64, String)>,
    /// No new request is taken before this time.
    quiet_until: u64,
    /// When a user interface last asked for the waiting requests.
    approver_seen: Option<u64>,
}

impl Default for Agents {
    fn default() -> Self {
        Self::with_clock(Clock::system())
    }
}

impl Agents {
    pub(crate) fn with_clock(clock: Clock) -> Self {
        Self {
            clock,
            requests: Vec::new(),
            made: VecDeque::new(),
            listed: VecDeque::new(),
            quiet_until: 0,
            approver_seen: None,
        }
    }

    fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    fn index(&self, id: &[u8]) -> Result<usize, proto::Error> {
        let id = convert::item_id(id).map_err(|_| unknown_request())?;
        self.requests
            .iter()
            .position(|request| request.id == id)
            .ok_or_else(unknown_request)
    }

    /// What may be told of a request.
    fn state_of(&self, index: usize, now: u64) -> proto::AgentRequestState {
        let request = &self.requests[index];
        let record = &request.record;
        proto::AgentRequestState {
            request_id: request.id.as_bytes().to_vec(),
            // Both enumerations number the states alike.
            state: record.state,
            origin: record.origin.clone(),
            item_id: record.login_item_id.clone(),
            title: record.login_title.clone(),
            username: record.login_username.clone(),
            agent: record.agent.clone(),
            requested_ms: record.requested_ms,
            decided_ms: record.decided_ms,
            decided_by: record.decided_by.clone(),
            ended_ms: record.ended_ms,
            device_id: record.device_id.clone(),
            remaining_ms: request
                .deadline()
                .map_or(0, |deadline| deadline.saturating_sub(now)),
            approver: self
                .approver_seen
                .is_some_and(|seen| now.saturating_sub(seen) < APPROVER_MS),
        }
    }

    fn reply(&self, index: usize, now: u64) -> Reply {
        Ok(response::Body::AgentRequestState(self.state_of(index, now)))
    }

    /// The logins of the site an agent names (§3.3), without secrets.
    pub(crate) fn logins(&mut self, vault: &mut Vault, request: &proto::AgentLogins) -> Reply {
        let origin = origin_of(&request.origin)?;
        let now = self.now();
        while self
            .listed
            .front()
            .is_some_and(|(time, _)| now.saturating_sub(*time) >= HOUR_MS)
        {
            self.listed.pop_front();
        }
        // Each site once, from the first time it was listed in the hour.
        let site = site_of(&origin);
        let seen = self.listed.iter().any(|(_, listed)| *listed == site);
        if !seen && self.listed.len() >= SITES_PER_HOUR {
            return Err(rate_limited(
                "the logins of too many sites were listed in the last hour",
            ));
        }
        let logins = candidates(vault, &origin)?
            .into_iter()
            .map(|candidate| proto::BridgeLogin {
                item_id: candidate.id.as_bytes().to_vec(),
                title: candidate.title,
                username: candidate.username,
                exact: candidate.level == Match::Exact,
            })
            .collect();
        if !seen {
            self.listed.push_back((now, site));
        }
        Ok(response::Body::AgentLoginList(proto::AgentLoginList {
            origin: origin.to_string(),
            logins,
        }))
    }

    /// Makes a sign-in request (§3.2) for the user to answer, and writes its
    /// record.
    pub(crate) fn request(
        &mut self,
        vault: &mut Vault,
        request: &proto::AgentRequestLogin,
    ) -> Reply {
        let origin = origin_of(&request.origin)?;
        let now = self.now();
        self.refresh(vault, now);
        // Locked, the agent is to ask the user to unlock: that comes first.
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        if self
            .requests
            .iter()
            .any(|request| request.state() == AgentState::Pending)
        {
            return Err(busy("another sign-in request is waiting for the user"));
        }
        if now < self.quiet_until {
            let seconds = (self.quiet_until - now).div_ceil(1000);
            return Err(busy(format!(
                "a sign-in request ended without an approval a moment ago; wait {seconds} seconds"
            )));
        }
        prune(&mut self.made, now);
        if self.made.len() >= REQUESTS_PER_HOUR {
            return Err(rate_limited(
                "too many sign-in requests were made in the last hour",
            ));
        }
        let found = candidates(vault, &origin)?;
        let login = if request.item_id.is_empty() {
            match found.as_slice() {
                [only] => only,
                [] => return Err(no_login()),
                _ => {
                    return Err(proto::Error::new(
                        ErrorCode::InvalidInput,
                        "several logins of this site match: name one",
                    ));
                }
            }
        } else {
            let id = convert::item_id(&request.item_id).map_err(|_| no_login())?;
            found
                .iter()
                .find(|candidate| candidate.id == id)
                .ok_or_else(no_login)?
        };
        let record = AgentRequest {
            agent: agent_name(&request.agent),
            origin: origin.to_string(),
            login_item_id: login.id.as_bytes().to_vec(),
            login_title: login.title.clone(),
            login_username: login.username.clone(),
            requested_ms: now,
            state: AgentState::Pending as i32,
            decided_ms: 0,
            decided_by: Vec::new(),
            ended_ms: 0,
            device_id: vault.device_id().as_bytes().to_vec(),
        };
        let id = vault
            .quietly(|vault| vault.insert(record.clone()))
            .map_err(vault_error)?;
        self.made.push_back(now);
        self.requests.push(Request {
            id,
            record,
            unwritten: false,
        });
        self.forget_old();
        log("an AI agent asks to sign in: waiting for the user");
        self.reply(self.requests.len() - 1, now)
    }

    /// Where a request stands, now.
    pub(crate) fn status(&mut self, vault: &mut Vault, id: &[u8]) -> Reply {
        let index = self.index(id)?;
        let now = self.now();
        self.refresh(vault, now);
        self.reply(index, now)
    }

    /// Takes back a request that waits or is approved and unused (§3.2).
    pub(crate) fn cancel(&mut self, vault: &mut Vault, id: &[u8]) -> Reply {
        let index = self.index(id)?;
        let now = self.now();
        self.refresh(vault, now);
        match self.requests[index].state() {
            AgentState::Pending => {
                self.quiet_until = self.quiet_until.max(now.saturating_add(COOL_DOWN_MS));
                self.requests[index].end(AgentState::Cancelled, now);
            }
            AgentState::Approved => self.requests[index].end(AgentState::Cancelled, now),
            _ => {}
        }
        self.write(vault);
        self.reply(index, now)
    }

    /// Ends every open request: the password domain is about to be locked.
    /// Their records are written while it still can be.
    pub(crate) fn lock(&mut self, vault: &mut Vault) {
        let now = self.now();
        self.end_all(now);
        self.write(vault);
    }

    /// Called every second: ends what ran out of time, and everything open if
    /// the password domain locked itself.
    pub(crate) fn tick(&mut self, vault: &mut Vault) {
        let now = self.now();
        self.refresh(vault, now);
    }

    /// Called when the password domain was unlocked: writes the records that
    /// changed while it was locked, and ends the records this device left
    /// open when its daemon stopped (§8.1).
    pub(crate) fn unlocked(&mut self, vault: &mut Vault) {
        self.write(vault);
        let device = vault.device_id().as_bytes().to_vec();
        let items = match vault.quietly(|vault| vault.list::<Password>()) {
            Ok(items) => items,
            Err(error) => {
                log(&format!("cannot read the audit log: {error}"));
                return;
            }
        };
        let now = self.now();
        for (id, content) in items {
            let Content::AgentRequest(mut record) = content else {
                continue;
            };
            let left_open = record.device_id == device
                && !record.state().is_final()
                && !self.requests.iter().any(|request| request.id == id);
            if left_open {
                record.state = AgentState::Expired as i32;
                record.ended_ms = now;
                if let Err(error) = vault.quietly(|vault| vault.update(id, record)) {
                    log(&format!("cannot end a sign-in request left open: {error}"));
                }
            }
        }
    }

    fn end_all(&mut self, now: u64) {
        for request in &mut self.requests {
            match request.state() {
                AgentState::Pending => {
                    self.quiet_until = self.quiet_until.max(now.saturating_add(COOL_DOWN_MS));
                    request.end(AgentState::Revoked, now);
                }
                AgentState::Approved => request.end(AgentState::Revoked, now),
                _ => {}
            }
        }
    }

    /// Ends what ran out of time, and everything open if the password domain
    /// is locked; writes the records that changed.
    fn refresh(&mut self, vault: &mut Vault, now: u64) {
        if !vault.is_unlocked(DomainId::Password) {
            self.end_all(now);
            return;
        }
        for request in &mut self.requests {
            let state = request.state();
            // It ended at its deadline, however late this is noticed.
            if let Some(deadline) = request.deadline().filter(|deadline| now >= *deadline) {
                if state == AgentState::Pending {
                    self.quiet_until = self.quiet_until.max(deadline.saturating_add(COOL_DOWN_MS));
                }
                request.end(AgentState::Expired, deadline);
            }
        }
        self.write(vault);
    }

    /// Writes the records that changed, if the password domain is unlocked.
    fn write(&mut self, vault: &mut Vault) {
        if !vault.is_unlocked(DomainId::Password) {
            return;
        }
        for request in self.requests.iter_mut().filter(|request| request.unwritten) {
            match vault.quietly(|vault| vault.update(request.id, request.record.clone())) {
                Ok(()) => request.unwritten = false,
                // Written when the domain is unlocked again.
                Err(VaultError::Locked(_)) => {}
                Err(error) => {
                    // Gone (deleted elsewhere) or broken: not tried again.
                    request.unwritten = false;
                    log(&format!(
                        "cannot write the record of a sign-in request: {error}"
                    ));
                }
            }
        }
    }

    /// Keeps the open requests, and the latest that ended.
    fn forget_old(&mut self) {
        let ended = self
            .requests
            .iter()
            .filter(|request| request.state().is_final())
            .count();
        let mut excess = ended.saturating_sub(ENDED_KEPT);
        self.requests.retain(|request| {
            if excess > 0 && request.state().is_final() && !request.unwritten {
                excess -= 1;
                false
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
mod tests;
