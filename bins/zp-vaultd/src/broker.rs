//! What the daemon does for the agent broker (`docs/spec/broker.md`): the
//! sign-in requests of AI agents, the grants the user gives them, and their
//! records in the audit log.
//!
//! A grant lives here, in this process's memory, and nowhere else: the
//! records in the vault say what happened and grant nothing (ADR-0014).
//! Nothing done for an agent counts as the user's activity: the vault is used
//! quietly, and locks itself as if the agent were not there (§5.4).

use std::collections::{HashMap, HashSet, VecDeque};

use zp_crypto::{DomainId, ItemId, Password};
use zp_ipc::proto::{self, ErrorCode, response};
use zp_origin::{Match, Origin, PageAddress};
use zp_vault::model::{AgentDecision, AgentRequest, AgentState, AgentVerdict, Content, Login};
use zp_vault::{Clock, Vault, VaultError};

use crate::convert::{self, vault_error};
use crate::service::{Reply, log};

/// How long a request waits for the user's answer.
pub(crate) const ANSWER_MS: u64 = 2 * 60 * 1000;
/// How long an approval may wait for ZeroPass to start signing in.
pub(crate) const GRANT_MS: u64 = 2 * 60 * 1000;
/// How long ZeroPass may take to sign in, once it started (§5.2).
pub(crate) const RUN_MS: u64 = 3 * 60 * 1000;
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
/// What in the path of a page says that it does something other than sign
/// in (§7.2): an approval to sign in is not to be spent there.
const ACTION_WORDS: &[&str] = &[
    "delete",
    "remove",
    "deactivat",
    "destroy",
    "close",
    "cancel",
    "terminat",
    "password",
    "passwd",
    "reset",
    "change",
    "security",
    "setting",
    "preference",
    "billing",
    "payment",
    "checkout",
    "transfer",
    "withdraw",
    "2fa",
    "mfa",
    "otp",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "sudo",
    "reauth",
    "re-auth",
    "confirm",
    "verify",
    "admin",
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "unsubscribe",
    "oauth",
    "authorize",
    "consent",
];
/// Why ZeroPass could not sign in, as the extension may tell it (§7.4).
const FAILURES: &[&str] = &[
    "no_form",
    "rejected",
    "needs_user",
    "not_sent",
    "left",
    "timeout",
];

/// Whether the path of a page says that it does something other than sign
/// in (§7.2).
fn acts(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    ACTION_WORDS.iter().any(|word| path.contains(word))
}

/// The page an agent named, if it may be opened to sign in (§7.2, 3): of
/// the request's very origin, not its first page, nothing in its path that
/// does something else. Without its query and fragment.
fn named_page(text: &str, origin: &Origin) -> Option<String> {
    let page = PageAddress::parse(text, false).ok()?;
    (page.origin == *origin && page.path != "/" && !acts(&page.path)).then_some(page.url)
}

/// Where the login was saved for the request's origin (§7.2, 1): its first
/// URL of that very origin, else its first of the same site. Without the
/// fragment.
fn saved_page(login: &Login, origin: &Origin) -> Option<String> {
    let first = |level: Match| {
        login
            .urls
            .iter()
            .find(|url| origin.matches(url) == Some(level))
    };
    let url = first(Match::Exact).or_else(|| first(Match::Site))?;
    PageAddress::parse(url, true).ok().map(|page| page.url)
}

/// A link to sign in that the saved page shows, if it may be followed
/// (§7.2, 2): to a page the login matches, nothing in its path that does
/// something else. Without the fragment.
fn sign_in_link(text: &str, login: &Login) -> Option<String> {
    let page = PageAddress::parse(text, true).ok()?;
    let matches = page
        .origin
        .best_match(login.urls.iter().map(String::as_str))
        .is_some();
    (matches && !acts(&page.path)).then_some(page.url)
}

/// What the extension said went wrong, as it is recorded (§7.4).
fn failure_of(text: &str) -> &'static str {
    FAILURES
        .iter()
        .find(|known| **known == text)
        .copied()
        .unwrap_or("rejected")
}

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

/// Until when a request may be answered (waiting) or used (approved), by
/// the clock of the device that reads its record.
fn deadline(record: &AgentRequest) -> Option<u64> {
    match record.state() {
        AgentState::Pending => Some(record.requested_ms.saturating_add(ANSWER_MS)),
        AgentState::Approved => Some(record.decided_ms.saturating_add(GRANT_MS)),
        AgentState::SigningIn => Some(record.started_ms.saturating_add(RUN_MS)),
        _ => None,
    }
}

/// Whether `decision` revokes its request.
fn revokes(decision: &AgentDecision) -> bool {
    decision.verdict() == AgentVerdict::Revoke
}

/// The first decision on each request among `items` that `wanted` takes,
/// by the request's item.
fn first_decisions(
    items: &[(ItemId, Content)],
    wanted: impl Fn(&AgentDecision) -> bool,
) -> HashMap<ItemId, AgentDecision> {
    let mut first: HashMap<ItemId, AgentDecision> = HashMap::new();
    for (_, content) in items {
        let Content::AgentDecision(decision) = content else {
            continue;
        };
        if !wanted(decision) {
            continue;
        }
        let Some(request) = ItemId::from_slice(&decision.request_item_id) else {
            continue;
        };
        let earlier = first
            .get(&request)
            .is_none_or(|known| decision.decided_ms < known.decided_ms);
        if earlier {
            first.insert(request, decision.clone());
        }
    }
    first
}

/// A sign-in request as the vault records it: one that another device
/// received, or that this device received before its daemon last started.
struct Recorded {
    id: ItemId,
    record: AgentRequest,
    /// The first decision any device recorded on it (§8.2).
    decided: Option<AgentDecision>,
    /// The first revocation of it (§8.3), which may follow the decision.
    revoked: Option<AgentDecision>,
}

impl Recorded {
    /// Reads the record of `id` and the decisions on it.
    fn read(vault: &mut Vault, id: &[u8]) -> Result<Self, proto::Error> {
        let id = convert::item_id(id).map_err(|_| unknown_request())?;
        let items = vault.list::<Password>().map_err(vault_error)?;
        let decided = first_decisions(&items, |_| true).remove(&id);
        let revoked = first_decisions(&items, revokes).remove(&id);
        let record = items
            .into_iter()
            .find_map(|(item, content)| match content {
                Content::AgentRequest(record) if item == id => Some(record),
                _ => None,
            })
            .ok_or_else(unknown_request)?;
        Ok(Self {
            id,
            record,
            decided,
            revoked,
        })
    }

    /// Whether this device may still decide on it (§6.3): another device
    /// received it, it waits, nobody decided yet, and it is not two minutes
    /// old by this device's clock.
    fn open(&self, device: &[u8], now: u64) -> bool {
        self.record.device_id != device
            && self.record.state() == AgentState::Pending
            && self.decided.is_none()
            && deadline(&self.record).is_some_and(|deadline| now < deadline)
    }

    /// What may be told of it. A decision that has not reached the device
    /// that received the request yet shows as its decision: an approval as
    /// an answer that device is still to follow, a denial or a revocation as
    /// the end of the request, for it is over for the user either way.
    fn state(&self, now: u64) -> proto::AgentRequestState {
        let record = &self.record;
        let (decided_ms, decided_by) = match &self.decided {
            Some(decision) if record.decided_ms == 0 => {
                (decision.decided_ms, decision.device_id.clone())
            }
            _ => (record.decided_ms, record.decided_by.clone()),
        };
        let pending = record.state() == AgentState::Pending;
        let open = !record.state().is_final();
        let (state, ended_ms) = match (&self.decided, &self.revoked) {
            (Some(decision), _) if pending && decision.verdict() == AgentVerdict::Deny => {
                (AgentState::Denied as i32, decision.decided_ms)
            }
            (_, Some(revocation)) if open => (AgentState::Revoked as i32, revocation.decided_ms),
            _ => (record.state, record.ended_ms),
        };
        proto::AgentRequestState {
            request_id: self.id.as_bytes().to_vec(),
            state,
            origin: record.origin.clone(),
            item_id: record.login_item_id.clone(),
            title: record.login_title.clone(),
            username: record.login_username.clone(),
            agent: record.agent.clone(),
            requested_ms: record.requested_ms,
            decided_ms,
            decided_by,
            ended_ms,
            device_id: record.device_id.clone(),
            remaining_ms: deadline(record).map_or(0, |deadline| deadline.saturating_sub(now)),
            approver: false,
            failure: record.failure.clone(),
        }
    }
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
    /// The page the agent named, if it may be opened (§7.2, 3). In memory
    /// only: the record does not keep it.
    page: Option<String>,
    /// How signing in goes, once it started.
    run: Run,
}

/// What ZeroPass did so far, signing in for one request (§7).
#[derive(Default)]
struct Run {
    /// The pages opened, in order: none is opened twice.
    opened: Vec<String>,
    /// Whether a link to sign in may be followed next: only from the page
    /// the login was saved for.
    link_next: bool,
    /// Whether the page the agent named was offered.
    page_offered: bool,
    /// Whether the password was given: once.
    password_given: bool,
    /// Whether the one-time code was asked for: once.
    code_given: bool,
}

impl Request {
    fn state(&self) -> AgentState {
        self.record.state()
    }

    /// Until when it may be answered (waiting) or used (approved).
    fn deadline(&self) -> Option<u64> {
        deadline(&self.record)
    }

    /// Approved, by `device`.
    fn approve(&mut self, device: Vec<u8>, now: u64) {
        self.record.state = AgentState::Approved as i32;
        self.record.decided_ms = now;
        self.record.decided_by = device;
        self.unwritten = true;
    }

    /// Denied, by `device`.
    fn deny(&mut self, device: Vec<u8>, now: u64) {
        self.record.decided_ms = now;
        self.record.decided_by = device;
        self.end(AgentState::Denied, now);
    }

    fn end(&mut self, state: AgentState, now: u64) {
        self.record.state = state as i32;
        self.record.ended_ms = now;
        self.unwritten = true;
    }

    /// ZeroPass could not sign in, for `failure` (§7.4).
    fn fail(&mut self, failure: &str, now: u64) {
        self.record.failure = failure_of(failure).to_owned();
        self.end(AgentState::Failed, now);
    }

    /// The next page to look for the sign-in form on (§7.2), after the one
    /// opened last showed none: the link to sign in that it shows, if it
    /// was the saved page, else the page the agent named. `None` when none
    /// is left.
    fn next_page(&mut self, link: Option<String>) -> Option<String> {
        let opened = |page: &String| self.run.opened.contains(page);
        let link = if std::mem::take(&mut self.run.link_next) {
            link.filter(|link| !opened(link))
        } else {
            None
        };
        let next = match link {
            Some(link) => link,
            None if std::mem::replace(&mut self.run.page_offered, true) => return None,
            None => self.page.clone().filter(|page| !opened(page))?,
        };
        self.run.opened.push(next.clone());
        Some(next)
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

    fn approver_at(&self, now: u64) -> bool {
        self.approver_seen
            .is_some_and(|seen| now.saturating_sub(seen) < APPROVER_MS)
    }

    /// Whether a user interface asked for the waiting requests a moment ago
    /// (§6.2): someone is there to approve them, or to unlock.
    pub(crate) fn approver(&self) -> bool {
        self.approver_at(self.now())
    }

    /// No new request before a minute from `now` (§5.2).
    fn hold_off(&mut self, now: u64) {
        self.quiet_until = self.quiet_until.max(now.saturating_add(COOL_DOWN_MS));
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
            approver: self.approver_at(now),
            failure: record.failure.clone(),
        }
    }

    fn reply(&self, index: usize, now: u64) -> Reply {
        Ok(response::Body::AgentRequestState(self.state_of(index, now)))
    }

    /// The requests this daemon received that wait for the user or are
    /// approved and unused, the newest first (§6.2). Uses no key: the
    /// vault is not even opened for it. Asking says that a user interface
    /// is there to approve them.
    pub(crate) fn pending(&mut self, vault: Option<&mut Vault>) -> Reply {
        let now = self.now();
        if let Some(vault) = vault {
            self.refresh(vault, now);
        }
        self.approver_seen = Some(now);
        let requests = (0..self.requests.len())
            .rev()
            .filter(|index| !self.requests[*index].state().is_final())
            .map(|index| self.state_of(index, now))
            .collect();
        Ok(response::Body::AgentRequestList(proto::AgentRequestList {
            requests,
        }))
    }

    /// Whether the request `id` waits for an answer that may be an
    /// approval: only then is the user asked to verify (§6.2). Otherwise
    /// deciding on it changes nothing.
    pub(crate) fn may_approve(
        &mut self,
        vault: &mut Vault,
        id: &[u8],
    ) -> Result<bool, proto::Error> {
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        if let Ok(index) = self.index(id) {
            return Ok(self.requests[index].state() == AgentState::Pending);
        }
        let device = vault.device_id().as_bytes().to_vec();
        Ok(Recorded::read(vault, id)?.open(&device, now))
    }

    /// Approves or denies the request `id` (§6.2, §6.3); an approval only
    /// if the user was `verified` for it. A request another device received
    /// is answered with a decision for sync to carry there. What can no
    /// longer be decided stays as it is. The user's own doing: it counts as
    /// activity, and keeps the vault unlocked for the grant to be used.
    pub(crate) fn decide(
        &mut self,
        vault: &mut Vault,
        id: &[u8],
        approve: bool,
        verified: bool,
    ) -> Reply {
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        let device = vault.device_id().as_bytes().to_vec();
        if approve && !verified {
            // Nothing to approve: the request does not wait (any more).
            return match self.index(id) {
                Ok(index) => self.reply(index, now),
                Err(_) => Ok(response::Body::AgentRequestState(
                    Recorded::read(vault, id)?.state(now),
                )),
            };
        }
        if let Ok(index) = self.index(id) {
            if self.requests[index].state() == AgentState::Pending {
                if approve {
                    self.requests[index].approve(device, now);
                    log("the user approved a sign-in request of an AI agent");
                } else {
                    self.requests[index].deny(device, now);
                    self.hold_off(now);
                    log("the user denied a sign-in request of an AI agent");
                }
                self.store(vault, false);
            }
            return self.reply(index, now);
        }
        let mut recorded = Recorded::read(vault, id)?;
        if recorded.open(&device, now) {
            let verdict = if approve {
                AgentVerdict::Approve
            } else {
                AgentVerdict::Deny
            };
            let decision = AgentDecision {
                request_item_id: recorded.id.as_bytes().to_vec(),
                verdict: verdict as i32,
                decided_ms: now,
                device_id: device,
            };
            vault.insert(decision.clone()).map_err(vault_error)?;
            log(if approve {
                "the user approved a sign-in request another device received"
            } else {
                "the user denied a sign-in request another device received"
            });
            recorded.decided = Some(decision);
        }
        Ok(response::Body::AgentRequestState(recorded.state(now)))
    }

    /// Follows the decisions on this daemon's requests that sync brought in
    /// (§6.3); `written` are the items of the password domain that the
    /// applied ops wrote. A decision that arrives after the request ended
    /// (by this device's clock) changes nothing, but a revocation still ends
    /// an approved request.
    pub(crate) fn synced(&mut self, vault: &mut Vault, written: &[ItemId]) {
        if written.is_empty()
            || self
                .requests
                .iter()
                .all(|request| request.state().is_final())
        {
            return;
        }
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return;
        }
        let mut followed = false;
        for item in written {
            let Ok(Content::AgentDecision(decision)) =
                vault.quietly(|vault| vault.get_content::<Password>(*item))
            else {
                continue;
            };
            let Some(index) = self
                .requests
                .iter()
                .position(|request| request.id.as_bytes().as_slice() == decision.request_item_id)
            else {
                continue;
            };
            followed |= self.follow(index, &decision, now);
        }
        if followed {
            // The user decided, if on another device.
            self.store(vault, false);
        }
    }

    /// Follows one decision on the request at `index`; whether it changed.
    fn follow(&mut self, index: usize, decision: &AgentDecision, now: u64) -> bool {
        let request = &mut self.requests[index];
        let device = decision.device_id.clone();
        match (request.state(), decision.verdict()) {
            (AgentState::Pending, AgentVerdict::Approve) => {
                request.approve(device, now);
                log("a sign-in request of an AI agent was approved on another device");
            }
            (AgentState::Pending, AgentVerdict::Deny) => {
                request.deny(device, now);
                self.hold_off(now);
                log("a sign-in request of an AI agent was denied on another device");
            }
            (AgentState::Pending, AgentVerdict::Revoke) => {
                request.end(AgentState::Revoked, now);
                self.hold_off(now);
            }
            (AgentState::Approved | AgentState::SigningIn, AgentVerdict::Revoke) => {
                request.end(AgentState::Revoked, now);
            }
            _ => return false,
        }
        true
    }

    /// The audit log (§8.3): the records of the sign-in requests of every
    /// device, the newest first, at most `limit` of them (0 for all). The
    /// requests this daemon holds are told as they stand, even before their
    /// records are written.
    pub(crate) fn audit_log(&mut self, vault: &mut Vault, limit: u32) -> Reply {
        let now = self.now();
        self.refresh(vault, now);
        let items = vault.list::<Password>().map_err(vault_error)?;
        let mut decisions = first_decisions(&items, |_| true);
        let mut revocations = first_decisions(&items, revokes);
        let mut requests: Vec<proto::AgentRequestState> = items
            .into_iter()
            .filter_map(|(id, content)| match content {
                Content::AgentRequest(record) => Some((id, record)),
                _ => None,
            })
            .map(
                |(id, record)| match self.requests.iter().position(|request| request.id == id) {
                    Some(index) => self.state_of(index, now),
                    None => Recorded {
                        id,
                        record,
                        decided: decisions.remove(&id),
                        revoked: revocations.remove(&id),
                    }
                    .state(now),
                },
            )
            .collect();
        requests.sort_by(|a, b| {
            b.requested_ms
                .cmp(&a.requested_ms)
                .then_with(|| b.request_id.cmp(&a.request_id))
        });
        if limit > 0 {
            requests.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        }
        Ok(response::Body::AgentRequestList(proto::AgentRequestList {
            requests,
        }))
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
            started_ms: 0,
            failure: String::new(),
        };
        let id = vault
            .quietly(|vault| vault.insert(record.clone()))
            .map_err(vault_error)?;
        self.made.push_back(now);
        self.requests.push(Request {
            id,
            record,
            unwritten: false,
            page: named_page(&request.page, &origin),
            run: Run::default(),
        });
        self.forget_old();
        log("an AI agent asks to sign in: waiting for the user");
        self.reply(self.requests.len() - 1, now)
    }

    /// The frame's origin and its tab's top frame's, as the extension's
    /// bridge names them (`docs/spec/extension.md` §4).
    fn frame(origin: &str, top: &str) -> Result<(Origin, Option<Origin>), proto::Error> {
        let parse = |text: &str| {
            Origin::parse(text).map_err(|error| convert::bad_request(&error.to_string()))
        };
        let top = if top.is_empty() {
            None
        } else {
            Some(parse(top)?)
        };
        Ok((parse(origin)?, top))
    }

    /// The approved request that ZeroPass may start to sign in for in a tab
    /// whose top frame is of `origin` (§7.1, 2): one of the same site, not
    /// started yet, in time. Only a top frame starts: ZeroPass opens the
    /// tab's page.
    fn startable(&self, origin: &Origin, top: Option<&Origin>, now: u64) -> Option<usize> {
        if top.is_some() {
            return None;
        }
        self.requests.iter().position(|request| {
            request.state() == AgentState::Approved
                && request.deadline().is_some_and(|deadline| now < deadline)
                && Origin::parse(&request.record.origin).is_ok_and(|of| of.same_site(origin))
        })
    }

    /// The request `id` that ZeroPass is signing in for.
    fn signing_in(&self, id: &[u8]) -> Option<usize> {
        let index = self.index(id).ok()?;
        (self.requests[index].state() == AgentState::SigningIn).then_some(index)
    }

    /// The login of the request at `index`, read again, quietly.
    fn login(&self, vault: &mut Vault, index: usize) -> Option<Login> {
        let id = convert::item_id(&self.requests[index].record.login_item_id).ok()?;
        match vault.quietly(|vault| vault.get_content::<Password>(id)) {
            Ok(Content::Login(login)) => Some(login),
            _ => None,
        }
    }

    /// Whether ZeroPass may start to sign in, in the tab of a frame of
    /// `origin` (§7.1, 2): the extension then asks to as soon as a sign-in
    /// form shows.
    pub(crate) fn may_start(&mut self, vault: &mut Vault, origin: &str, top: &str) -> bool {
        let now = self.now();
        self.refresh(vault, now);
        Self::frame(origin, top)
            .is_ok_and(|(origin, top)| self.startable(&origin, top.as_ref(), now).is_some())
    }

    /// Starts to sign in for the approved request of the site of the tab
    /// (§7.1, 2): the request is signing in from now on, and the first page
    /// to open is the one the login was saved for (§7.2). Nothing (`Done`)
    /// without such a request.
    pub(crate) fn start(&mut self, vault: &mut Vault, request: &proto::BridgeAgentStart) -> Reply {
        let nothing = || Ok(response::Body::Done(proto::Done {}));
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        let (origin, top) = Self::frame(&request.origin, &request.top_origin)?;
        let Some(index) = self.startable(&origin, top.as_ref(), now) else {
            return nothing();
        };
        let saved = Origin::parse(&self.requests[index].record.origin)
            .ok()
            .and_then(|asked| saved_page(&self.login(vault, index)?, &asked));
        let request = &mut self.requests[index];
        request.record.state = AgentState::SigningIn as i32;
        request.record.started_ms = now;
        request.unwritten = true;
        request.run = Run {
            link_next: saved.is_some(),
            ..Run::default()
        };
        let first = match saved {
            Some(saved) => {
                request.run.opened.push(saved.clone());
                Some(saved)
            }
            None => request.next_page(None),
        };
        let reply = match first {
            Some(url) => {
                log("started to sign in for an AI agent");
                Ok(response::Body::BridgeAgentRun(proto::BridgeAgentRun {
                    request_id: request.id.as_bytes().to_vec(),
                    url,
                }))
            }
            None => {
                // The login is gone, and the agent named no page to try.
                request.fail("no_form", now);
                nothing()
            }
        };
        self.write(vault);
        reply
    }

    /// The next page to look for the sign-in form on (§7.2), after the one
    /// opened last showed none; `link` is the link to sign in that it shows,
    /// if any. Nothing (`Done`) when none is left.
    pub(crate) fn next(&mut self, vault: &mut Vault, request: &proto::BridgeAgentNext) -> Reply {
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        let Some(index) = self.signing_in(&request.request_id) else {
            return Ok(response::Body::Done(proto::Done {}));
        };
        let link = if request.link.is_empty() {
            None
        } else {
            self.login(vault, index)
                .and_then(|login| sign_in_link(&request.link, &login))
        };
        let request = &mut self.requests[index];
        Ok(match request.next_page(link) {
            Some(url) => response::Body::BridgeAgentRun(proto::BridgeAgentRun {
                request_id: request.id.as_bytes().to_vec(),
                url,
            }),
            None => response::Body::Done(proto::Done {}),
        })
    }

    /// The login being signed in to, for a sign-in form ZeroPass is about to
    /// fill (§7.1, 4), read again: it must still be there and belong to the
    /// page, a top frame. The user name always; the password if `password`,
    /// once. Nothing (`Done`) otherwise. Read quietly: signing in for an
    /// agent is not the user's activity (§5.4).
    pub(crate) fn fill(&mut self, vault: &mut Vault, request: &proto::BridgeAgentFill) -> Reply {
        let nothing = || Ok(response::Body::Done(proto::Done {}));
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        let (origin, top) = Self::frame(&request.origin, &request.top_origin)?;
        let Some(index) = self
            .signing_in(&request.request_id)
            .filter(|_| top.is_none())
        else {
            return nothing();
        };
        let Some(login) = self.login(vault, index).filter(|login| {
            origin
                .best_match(login.urls.iter().map(String::as_str))
                .is_some()
        }) else {
            log("a page the login does not belong to asked for it, signing in for an AI agent");
            return nothing();
        };
        let run = &mut self.requests[index].run;
        let mut credential = proto::BridgeCredential {
            username: login.username.clone(),
            password: String::new(),
        };
        if request.password {
            if std::mem::replace(&mut run.password_given, true) {
                return nothing();
            }
            credential.password.push_str(&login.password);
            log("gave the password to sign in for an AI agent");
        }
        Ok(response::Body::BridgeCredential(credential))
    }

    /// The login whose one-time code ZeroPass may fill now (§7.5): once, after
    /// the password, into a top frame the login belongs to. The front then
    /// verifies the user and takes the code.
    pub(crate) fn code_for(
        &mut self,
        vault: &mut Vault,
        request: &proto::BridgeAgentTotp,
    ) -> Result<Vec<u8>, proto::Error> {
        let refused = || {
            proto::Error::new(
                ErrorCode::Denied,
                "no one-time code may be filled here for an AI agent",
            )
        };
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        let (origin, top) = Self::frame(&request.origin, &request.top_origin)?;
        let index = self
            .signing_in(&request.request_id)
            .filter(|_| top.is_none())
            .ok_or_else(refused)?;
        let belongs = self.login(vault, index).is_some_and(|login| {
            origin
                .best_match(login.urls.iter().map(String::as_str))
                .is_some()
        });
        let request = &mut self.requests[index];
        if !belongs || !request.run.password_given || request.run.code_given {
            return Err(refused());
        }
        request.run.code_given = true;
        Ok(request.record.login_item_id.clone())
    }

    /// How signing in ended (§7.1, 6), as the extension tells it.
    pub(crate) fn finish(&mut self, vault: &mut Vault, request: &proto::BridgeAgentEnd) -> Reply {
        let now = self.now();
        self.refresh(vault, now);
        if let Some(index) = self.signing_in(&request.request_id) {
            if request.signed_in {
                self.requests[index].end(AgentState::SignedIn, now);
                log("signed in for an AI agent");
            } else {
                self.requests[index].fail(&request.failure, now);
                log(&format!(
                    "could not sign in for an AI agent: {}",
                    self.requests[index].record.failure
                ));
            }
            self.write(vault);
        }
        Ok(response::Body::Done(proto::Done {}))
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
                self.hold_off(now);
                self.requests[index].end(AgentState::Cancelled, now);
            }
            AgentState::Approved => self.requests[index].end(AgentState::Cancelled, now),
            _ => {}
        }
        self.write(vault);
        self.reply(index, now)
    }

    /// The user ends a request at once (§8.3), or every request still open
    /// (`id` empty); nobody is asked to confirm. A request this daemon holds
    /// is revoked here and now: the next `BridgeAgentFill` gets nothing.
    /// One another device received gets a decision to revoke it (§8.2),
    /// which that device follows when it syncs, if the request is still open
    /// there. Revoking what already ended changes nothing.
    pub(crate) fn revoke(&mut self, vault: &mut Vault, id: &[u8]) -> Reply {
        let now = self.now();
        self.refresh(vault, now);
        if !vault.is_unlocked(DomainId::Password) {
            return Err(convert::locked(DomainId::Password));
        }
        let all = id.is_empty();
        let wanted = if all {
            None
        } else {
            Some(convert::item_id(id).map_err(|_| unknown_request())?)
        };
        let named = |item: ItemId| wanted.is_none_or(|wanted| wanted == item);

        let mut held = false;
        let mut waited = false;
        let mut ended_here = 0;
        for request in self.requests.iter_mut().filter(|request| named(request.id)) {
            held = true;
            match request.state() {
                AgentState::Pending => {
                    waited = true;
                    ended_here += 1;
                    request.end(AgentState::Revoked, now);
                }
                AgentState::Approved | AgentState::SigningIn => {
                    ended_here += 1;
                    request.end(AgentState::Revoked, now);
                }
                _ => {}
            }
        }
        if waited {
            self.hold_off(now);
        }
        if ended_here > 0 {
            // The user's doing.
            self.store(vault, false);
            log("the user revoked a sign-in request of an AI agent");
        }
        if held && !all {
            return Ok(response::Body::Done(proto::Done {}));
        }

        // The requests of other devices, as the vault records them.
        let device = vault.device_id().as_bytes().to_vec();
        let items = vault.list::<Password>().map_err(vault_error)?;
        let ended: HashSet<ItemId> = items
            .iter()
            .filter_map(|(_, content)| match content {
                Content::AgentDecision(decision)
                    if matches!(
                        decision.verdict(),
                        AgentVerdict::Deny | AgentVerdict::Revoke
                    ) =>
                {
                    ItemId::from_slice(&decision.request_item_id)
                }
                _ => None,
            })
            .collect();
        let mut found = held;
        let mut revoked = Vec::new();
        for (item, content) in &items {
            let Content::AgentRequest(record) = content else {
                continue;
            };
            if !named(*item) {
                continue;
            }
            found = true;
            // Open there, as far as this device can tell: not ended, nobody
            // denied or revoked it, and it may still wait or be approved by
            // this device's clock.
            let latest = record
                .requested_ms
                .saturating_add(ANSWER_MS)
                .saturating_add(GRANT_MS)
                .saturating_add(RUN_MS);
            let open = record.device_id != device
                && !record.state().is_final()
                && !ended.contains(item)
                && now < latest;
            if open {
                revoked.push(*item);
            }
        }
        if !found {
            return Err(unknown_request());
        }
        for request in revoked {
            vault
                .insert(AgentDecision {
                    request_item_id: request.as_bytes().to_vec(),
                    verdict: AgentVerdict::Revoke as i32,
                    decided_ms: now,
                    device_id: device.clone(),
                })
                .map_err(vault_error)?;
            log("the user revoked a sign-in request another device received");
        }
        Ok(response::Body::Done(proto::Done {}))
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
                AgentState::Approved | AgentState::SigningIn => {
                    request.end(AgentState::Revoked, now);
                }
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
                match state {
                    AgentState::Pending => {
                        self.quiet_until =
                            self.quiet_until.max(deadline.saturating_add(COOL_DOWN_MS));
                        request.end(AgentState::Expired, deadline);
                    }
                    AgentState::SigningIn => request.fail("timeout", deadline),
                    _ => request.end(AgentState::Expired, deadline),
                }
            }
        }
        self.write(vault);
    }

    /// Writes the records that changed, if the password domain is unlocked,
    /// quietly: what is done for an agent is not the user's activity.
    fn write(&mut self, vault: &mut Vault) {
        self.store(vault, true);
    }

    /// Writes the records that changed, if the password domain is unlocked;
    /// unless `quietly`, as the user's activity.
    fn store(&mut self, vault: &mut Vault, quietly: bool) {
        if !vault.is_unlocked(DomainId::Password) {
            return;
        }
        for request in self.requests.iter_mut().filter(|request| request.unwritten) {
            let (id, record) = (request.id, request.record.clone());
            let written = if quietly {
                vault.quietly(|vault| vault.update(id, record))
            } else {
                vault.update(id, record)
            };
            match written {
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
