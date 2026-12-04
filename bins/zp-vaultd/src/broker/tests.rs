//! The sign-in requests of AI agents, against a vault kept in memory and a
//! clock the tests move.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use zp_crypto::KdfParams;
use zp_vault::model::{Login, SecureNote};
use zp_vault::{AutoLock, CreateOptions, KdfChoice, Place};

use super::*;

const PASSWORD: &str = "correct horse battery staple";
const SECRET: &str = "hunter2-hunter2-hunter2";
const START: u64 = 1_800_000_000_000;
const EXAMPLE: &str = "https://example.com";

struct Fixture {
    now: Arc<AtomicU64>,
    vault: Vault,
    agents: Agents,
    github_alice: ItemId,
    github_bob: ItemId,
    example: ItemId,
    note: ItemId,
}

fn login(title: &str, username: &str, url: &str) -> Login {
    let mut login = Login::default();
    login.title = title.into();
    login.username = username.into();
    login.password = SECRET.into();
    login.urls = vec![url.into()];
    login
}

fn code(error: proto::Error) -> ErrorCode {
    ErrorCode::try_from(error.code).unwrap()
}

fn state_of(reply: Reply) -> Result<proto::AgentRequestState, proto::Error> {
    match reply? {
        response::Body::AgentRequestState(state) => Ok(state),
        _ => panic!("not the state of a request"),
    }
}

impl Fixture {
    fn new() -> Self {
        let now = Arc::new(AtomicU64::new(START));
        let clock = {
            let now = Arc::clone(&now);
            Clock::from_fn(move || now.load(Ordering::SeqCst))
        };
        let options = CreateOptions {
            kdf: KdfChoice::Fixed(KdfParams::MINIMUM),
            clock: Some(clock.clone()),
            device_name: Some("test".into()),
        };
        let mut vault = Vault::create_in(Place::Memory, PASSWORD, None, options).unwrap();
        let github_alice = vault
            .insert(login("GitHub", "alice", "https://github.com"))
            .unwrap();
        let github_bob = vault
            .insert(login("GitHub", "bob", "https://github.com/login"))
            .unwrap();
        vault
            .insert(login("GitHub Gist", "carol", "https://gist.github.com"))
            .unwrap();
        let example = vault.insert(login("Example", "dave", EXAMPLE)).unwrap();
        let mut note = SecureNote::default();
        note.title = "https://example.com".into();
        note.body = SECRET.into();
        let note = vault.insert(note).unwrap();
        Self {
            now,
            vault,
            agents: Agents::with_clock(clock),
            github_alice,
            github_bob,
            example,
            note,
        }
    }

    fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn time(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn list(&mut self, origin: &str) -> Result<proto::AgentLoginList, proto::Error> {
        let request = proto::AgentLogins {
            origin: origin.into(),
        };
        match self.agents.logins(&mut self.vault, &request)? {
            response::Body::AgentLoginList(list) => Ok(list),
            _ => panic!("not a list of logins"),
        }
    }

    fn request_with(
        &mut self,
        origin: &str,
        item_id: Vec<u8>,
    ) -> Result<proto::AgentRequestState, proto::Error> {
        let request = proto::AgentRequestLogin {
            origin: origin.into(),
            item_id,
            agent: "claude-code 2.1.0".into(),
            page: origin.into(),
        };
        state_of(self.agents.request(&mut self.vault, &request))
    }

    fn request(
        &mut self,
        origin: &str,
        login: Option<ItemId>,
    ) -> Result<proto::AgentRequestState, proto::Error> {
        let item_id = login.map(|id| id.as_bytes().to_vec()).unwrap_or_default();
        self.request_with(origin, item_id)
    }

    fn status(&mut self, id: &[u8]) -> Result<proto::AgentRequestState, proto::Error> {
        state_of(self.agents.status(&mut self.vault, id))
    }

    fn cancel(&mut self, id: &[u8]) -> Result<proto::AgentRequestState, proto::Error> {
        state_of(self.agents.cancel(&mut self.vault, id))
    }

    /// The record of a request in the vault.
    /// Read quietly: looking does not keep the vault unlocked.
    fn record(&mut self, id: &[u8]) -> AgentRequest {
        let id = convert::item_id(id).unwrap();
        match &self
            .vault
            .quietly(|vault| vault.get_content::<Password>(id))
            .unwrap()
        {
            Content::AgentRequest(record) => record.clone(),
            _ => panic!("not the record of a request"),
        }
    }

    /// What a user interface is shown: `AgentPending`.
    fn pending(&mut self) -> Vec<proto::AgentRequestState> {
        match self.agents.pending(Some(&mut self.vault)).unwrap() {
            response::Body::AgentRequestList(list) => list.requests,
            _ => panic!("not a list of requests"),
        }
    }

    fn decide(
        &mut self,
        id: &[u8],
        approve: bool,
        verified: bool,
    ) -> Result<proto::AgentRequestState, proto::Error> {
        state_of(self.agents.decide(&mut self.vault, id, approve, verified))
    }

    fn may_approve(&mut self, id: &[u8]) -> Result<bool, proto::Error> {
        self.agents.may_approve(&mut self.vault, id)
    }

    fn log(&mut self, limit: u32) -> Vec<proto::AgentRequestState> {
        match self.agents.audit_log(&mut self.vault, limit).unwrap() {
            response::Body::AgentRequestList(list) => list.requests,
            _ => panic!("not a list of requests"),
        }
    }

    fn this_device(&self) -> Vec<u8> {
        self.vault.device_id().as_bytes().to_vec()
    }

    /// The record of a request that `device` received at `requested_ms`,
    /// as sync brings it.
    fn received_by(&mut self, device: &[u8], requested_ms: u64) -> ItemId {
        let mut record = AgentRequest::default();
        record.agent = "claude-code 2.1.0".into();
        record.origin = EXAMPLE.into();
        record.login_item_id = self.example.as_bytes().to_vec();
        record.login_title = "Example".into();
        record.login_username = "dave".into();
        record.requested_ms = requested_ms;
        record.state = AgentState::Pending as i32;
        record.device_id = device.to_vec();
        self.vault.insert(record).unwrap()
    }

    /// A decision `device` made on `request`, as sync brings it.
    fn decision(&mut self, request: &[u8], verdict: AgentVerdict, device: &[u8]) -> ItemId {
        let mut decision = AgentDecision::default();
        decision.request_item_id = request.to_vec();
        decision.verdict = verdict as i32;
        decision.decided_ms = self.time();
        decision.device_id = device.to_vec();
        self.vault.insert(decision).unwrap()
    }

    /// Every decision in the vault.
    fn decisions(&mut self) -> Vec<AgentDecision> {
        self.vault
            .quietly(|vault| vault.list::<Password>())
            .unwrap()
            .into_iter()
            .filter_map(|(_, content)| match content {
                Content::AgentDecision(decision) => Some(decision),
                _ => None,
            })
            .collect()
    }

    /// No auto-lock: for what takes longer than the user would be away.
    fn keep_unlocked(&mut self) {
        self.vault.set_auto_lock(AutoLock {
            password: None,
            hardware: None,
        });
    }

    fn set_auto_lock(&mut self, after: Duration) {
        self.vault.set_auto_lock(AutoLock {
            password: Some(after),
            hardware: Some(after),
        });
    }
}

#[test]
fn agent_names_keep_only_what_may_be_shown() {
    assert_eq!(agent_name("claude-code 2.1.0"), "claude-code 2.1.0");
    assert_eq!(
        agent_name("  Cursor (agent) @work +1/x_y  "),
        "Cursor (agent) @work +1/x_y"
    );
    // Line breaks and bidirectional controls cannot fake the approval screen.
    assert_eq!(
        agent_name("evil\nApprove now\u{202e}\u{200b}"),
        "evilApprove now"
    );
    assert_eq!(
        agent_name("<script>alert(1)</script>"),
        "scriptalert(1)/script"
    );
    assert_eq!(agent_name("エージェント"), "unknown");
    assert_eq!(agent_name(" \t "), "unknown");
    assert_eq!(agent_name(&"x".repeat(100)), "x".repeat(48));
    // What is cut at 48 characters does not end in a space.
    assert_eq!(agent_name(&format!("{} y", "x".repeat(47))), "x".repeat(47));
}

#[test]
fn the_logins_of_a_site_come_without_secrets() {
    let mut f = Fixture::new();
    let list = f
        .list("https://GitHub.com/login?return_to=%2F#top")
        .unwrap();
    assert_eq!(list.origin, "https://github.com");
    let found: Vec<_> = list
        .logins
        .iter()
        .map(|login| (login.title.as_str(), login.username.as_str(), login.exact))
        .collect();
    // Exact matches first, then by title; another host of the site too.
    assert_eq!(
        found,
        [
            ("GitHub", "alice", true),
            ("GitHub", "bob", true),
            ("GitHub Gist", "carol", false),
        ]
    );
    assert_eq!(list.logins[0].item_id, f.github_alice.as_bytes());
    assert!(!format!("{list:?}").contains(SECRET));
    // A site without logins, and a note that names a site, give nothing.
    assert!(f.list("https://unknown.test").unwrap().logins.is_empty());
    let list = f.list(EXAMPLE).unwrap();
    assert_eq!(list.logins.len(), 1);
    assert_eq!(list.logins[0].item_id, f.example.as_bytes());
}

#[test]
fn what_is_not_a_web_origin_is_refused() {
    let mut f = Fixture::new();
    for url in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com",
        "https://alice:secret@example.com/",
        "",
    ] {
        assert_eq!(
            code(f.list(url).unwrap_err()),
            ErrorCode::InvalidInput,
            "{url}"
        );
        assert_eq!(
            code(f.request(url, None).unwrap_err()),
            ErrorCode::InvalidInput,
            "{url}"
        );
    }
    // A login saved for https is not one of the same host over http.
    assert!(f.list("http://example.com").unwrap().logins.is_empty());
}

#[test]
fn a_request_waits_for_the_user_and_is_recorded() {
    let mut f = Fixture::new();
    let state = f.request("https://example.com/sign-in", None).unwrap();
    assert_eq!(state.state(), proto::AgentState::Pending);
    assert_eq!(state.origin, EXAMPLE);
    assert_eq!(state.item_id, f.example.as_bytes());
    assert_eq!(
        (state.title.as_str(), state.username.as_str()),
        ("Example", "dave")
    );
    assert_eq!(state.agent, "claude-code 2.1.0");
    assert_eq!(state.requested_ms, START);
    assert_eq!(state.remaining_ms, ANSWER_MS);
    assert_eq!(state.device_id, f.vault.device_id().as_bytes());
    // Nobody asked for the waiting requests: no user interface shows it.
    assert!(!state.approver);
    assert!(!format!("{state:?}").contains(SECRET));

    let record = f.record(&state.request_id);
    assert_eq!(record.state(), AgentState::Pending);
    assert_eq!(record.agent, "claude-code 2.1.0");
    assert_eq!(record.origin, EXAMPLE);
    assert_eq!(record.login_item_id, f.example.as_bytes());
    assert_eq!(record.login_title, "Example");
    assert_eq!(record.login_username, "dave");
    assert_eq!(record.requested_ms, START);
    assert_eq!(record.device_id, f.vault.device_id().as_bytes());

    f.advance(30_000);
    let state = f.status(&state.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Pending);
    assert_eq!(state.remaining_ms, ANSWER_MS - 30_000);
}

#[test]
fn one_of_several_logins_must_be_named() {
    let mut f = Fixture::new();
    let error = f.request("https://github.com", None).unwrap_err();
    assert_eq!(code(error), ErrorCode::InvalidInput);
    let state = f.request("https://github.com", Some(f.github_bob)).unwrap();
    assert_eq!(state.username, "bob");
    assert_eq!(state.origin, "https://github.com");
}

#[test]
fn only_a_login_of_the_site_can_be_asked_for() {
    let mut f = Fixture::new();
    for item_id in [
        // A login of another site: whether it exists is not told.
        f.github_alice.as_bytes().to_vec(),
        // Not a login.
        f.note.as_bytes().to_vec(),
        // Nothing at all.
        vec![7; 16],
        b"not an identifier".to_vec(),
    ] {
        let error = f.request_with(EXAMPLE, item_id).unwrap_err();
        assert_eq!(code(error), ErrorCode::ItemNotFound);
    }
    let error = f.request("https://unknown.test", None).unwrap_err();
    assert_eq!(code(error), ErrorCode::ItemNotFound);
    // None of these made a request.
    f.request(EXAMPLE, None).unwrap();
}

#[test]
fn one_request_waits_at_a_time() {
    let mut f = Fixture::new();
    f.request(EXAMPLE, None).unwrap();
    let error = f
        .request("https://github.com", Some(f.github_alice))
        .unwrap_err();
    assert_eq!(code(error), ErrorCode::Busy);
}

#[test]
fn an_unanswered_request_expires_and_holds_off_the_next() {
    let mut f = Fixture::new();
    let first = f.request(EXAMPLE, None).unwrap();
    f.advance(ANSWER_MS - 1);
    let state = f.status(&first.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Pending);
    assert_eq!(state.remaining_ms, 1);
    f.advance(1);
    let state = f.status(&first.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Expired);
    assert_eq!(state.ended_ms, START + ANSWER_MS);
    assert_eq!(state.remaining_ms, 0);
    let record = f.record(&first.request_id);
    assert_eq!(record.state(), AgentState::Expired);
    assert_eq!(record.ended_ms, START + ANSWER_MS);

    let error = f.request(EXAMPLE, None).unwrap_err();
    assert_eq!(code(error), ErrorCode::Busy);
    f.advance(COOL_DOWN_MS - 1);
    assert_eq!(code(f.request(EXAMPLE, None).unwrap_err()), ErrorCode::Busy);
    f.advance(1);
    f.request(EXAMPLE, None).unwrap();
}

#[test]
fn the_tick_ends_what_ran_out_of_time() {
    let mut f = Fixture::new();
    let state = f.request(EXAMPLE, None).unwrap();
    // Noticed a little late, it ended all the same at its deadline.
    f.advance(ANSWER_MS + 900);
    f.agents.tick(&mut f.vault);
    // Written by the tick, before anyone asked.
    let record = f.record(&state.request_id);
    assert_eq!(record.state(), AgentState::Expired);
    assert_eq!(record.ended_ms, START + ANSWER_MS);
    // The next request waits a minute from then.
    f.advance(COOL_DOWN_MS - 901);
    assert_eq!(code(f.request(EXAMPLE, None).unwrap_err()), ErrorCode::Busy);
    f.advance(1);
    f.request(EXAMPLE, None).unwrap();
}

#[test]
fn a_locked_vault_is_said_before_anything_else() {
    let mut f = Fixture::new();
    f.request(EXAMPLE, None).unwrap();
    f.agents.lock(&mut f.vault);
    f.vault.lock_all();
    // The request it ended holds off the next one, but the agent is to ask
    // the user to unlock first.
    let error = f.request(EXAMPLE, None).unwrap_err();
    assert_eq!(code(error), ErrorCode::Locked);
    f.vault.unlock_password(PASSWORD).unwrap();
    f.agents.unlocked(&mut f.vault);
    assert_eq!(code(f.request(EXAMPLE, None).unwrap_err()), ErrorCode::Busy);
}

#[test]
fn the_agent_can_take_its_request_back() {
    let mut f = Fixture::new();
    let state = f.request(EXAMPLE, None).unwrap();
    f.advance(1000);
    let cancelled = f.cancel(&state.request_id).unwrap();
    assert_eq!(cancelled.state(), proto::AgentState::Cancelled);
    assert_eq!(cancelled.ended_ms, START + 1000);
    assert_eq!(f.record(&state.request_id).state(), AgentState::Cancelled);
    // Again: nothing changes.
    f.advance(1000);
    let again = f.cancel(&state.request_id).unwrap();
    assert_eq!(again.state(), proto::AgentState::Cancelled);
    assert_eq!(again.ended_ms, START + 1000);
    // Taken back unanswered, it holds off the next request like a denial.
    assert_eq!(code(f.request(EXAMPLE, None).unwrap_err()), ErrorCode::Busy);
}

#[test]
fn at_most_ten_requests_an_hour() {
    let mut f = Fixture::new();
    f.keep_unlocked();
    for _ in 0..REQUESTS_PER_HOUR {
        let state = f.request(EXAMPLE, None).unwrap();
        f.cancel(&state.request_id).unwrap();
        f.advance(COOL_DOWN_MS);
    }
    let error = f.request(EXAMPLE, None).unwrap_err();
    assert_eq!(code(error), ErrorCode::RateLimited);
    // An hour after the first, there is room for one more.
    let spent = f.time() - START;
    f.advance(HOUR_MS - spent - 1);
    assert_eq!(
        code(f.request(EXAMPLE, None).unwrap_err()),
        ErrorCode::RateLimited
    );
    f.advance(1);
    f.request(EXAMPLE, None).unwrap();
}

#[test]
fn at_most_twenty_sites_are_listed_an_hour() {
    let mut f = Fixture::new();
    f.keep_unlocked();
    for site in 0..SITES_PER_HOUR {
        f.list(&format!("https://site{site}.example")).unwrap();
        f.advance(1000);
    }
    // The same sites as often as the agent likes, and their other hosts.
    for _ in 0..100 {
        f.list("https://site0.example").unwrap();
    }
    f.list("https://www.site1.example/login").unwrap();
    let error = f.list("https://another.example").unwrap_err();
    assert_eq!(code(error), ErrorCode::RateLimited);
    // An hour after the first site was listed, its place is free.
    let spent = f.time() - START;
    f.advance(HOUR_MS - spent);
    f.list("https://another.example").unwrap();
    assert_eq!(
        code(f.list("https://yet-another.example").unwrap_err()),
        ErrorCode::RateLimited
    );
}

#[test]
fn locking_revokes_open_requests_and_records_it_first() {
    let mut f = Fixture::new();
    let state = f.request(EXAMPLE, None).unwrap();
    f.advance(1000);
    f.agents.lock(&mut f.vault);
    f.vault.lock_all();
    let revoked = f.status(&state.request_id).unwrap();
    assert_eq!(revoked.state(), proto::AgentState::Revoked);
    assert_eq!(revoked.ended_ms, START + 1000);
    // Written before the keys were wiped.
    f.vault.unlock_password(PASSWORD).unwrap();
    let record = f.record(&state.request_id);
    assert_eq!(record.state(), AgentState::Revoked);
    assert_eq!(record.ended_ms, START + 1000);
}

#[test]
fn a_domain_that_locks_itself_ends_open_requests_recorded_on_unlock() {
    let mut f = Fixture::new();
    f.set_auto_lock(Duration::from_secs(60));
    let state = f.request(EXAMPLE, None).unwrap();
    f.advance(60_000);
    f.agents.tick(&mut f.vault);
    assert!(!f.vault.is_unlocked(DomainId::Password));
    let revoked = f.status(&state.request_id).unwrap();
    assert_eq!(revoked.state(), proto::AgentState::Revoked);
    // Asking again while locked does not end it a second time.
    f.advance(5000);
    assert_eq!(
        f.status(&state.request_id).unwrap().ended_ms,
        START + 60_000
    );
    f.vault.unlock_password(PASSWORD).unwrap();
    f.agents.unlocked(&mut f.vault);
    let record = f.record(&state.request_id);
    assert_eq!(record.state(), AgentState::Revoked);
    assert_eq!(record.ended_ms, START + 60_000);
}

#[test]
fn what_is_done_for_an_agent_does_not_keep_the_vault_unlocked() {
    let mut f = Fixture::new();
    f.set_auto_lock(Duration::from_secs(60));
    // The user last used the vault when it was made, at START.
    f.advance(50_000);
    f.list("https://github.com").unwrap();
    let state = f
        .request("https://github.com", Some(f.github_alice))
        .unwrap();
    f.status(&state.request_id).unwrap();
    f.agents.tick(&mut f.vault);
    f.advance(9_999);
    f.cancel(&state.request_id).unwrap();
    assert!(f.vault.is_unlocked(DomainId::Password));
    f.advance(1);
    assert!(!f.vault.is_unlocked(DomainId::Password));
    // Locked, the agent learns that and nothing else.
    assert_eq!(code(f.list(EXAMPLE).unwrap_err()), ErrorCode::Locked);
    f.advance(COOL_DOWN_MS);
    assert_eq!(
        code(f.request(EXAMPLE, None).unwrap_err()),
        ErrorCode::Locked
    );
}

#[test]
fn records_left_open_by_an_earlier_run_are_ended_on_unlock() {
    let mut f = Fixture::new();
    let this_device = f.vault.device_id().as_bytes().to_vec();
    let left = |state: AgentState, device: &[u8]| {
        let mut record = AgentRequest::default();
        record.origin = EXAMPLE.into();
        record.requested_ms = START - 3_600_000;
        record.state = state as i32;
        record.device_id = device.to_vec();
        record
    };
    let mine = f
        .vault
        .insert(left(AgentState::Approved, &this_device))
        .unwrap();
    let theirs = f.vault.insert(left(AgentState::Pending, &[9; 16])).unwrap();
    let ended = f
        .vault
        .insert(left(AgentState::Used, &this_device))
        .unwrap();
    // A request of this run stays as it is.
    let open = f.request(EXAMPLE, None).unwrap();
    f.advance(1000);
    f.agents.unlocked(&mut f.vault);

    let record = f.record(mine.as_bytes());
    assert_eq!(record.state(), AgentState::Expired);
    assert_eq!(record.ended_ms, START + 1000);
    // Another device's requests are that device's to end.
    assert_eq!(f.record(theirs.as_bytes()).state(), AgentState::Pending);
    assert_eq!(f.record(ended.as_bytes()).state(), AgentState::Used);
    assert_eq!(f.record(&open.request_id).state(), AgentState::Pending);
}

#[test]
fn only_requests_of_this_run_are_known() {
    let mut f = Fixture::new();
    for id in [
        vec![7; 16],
        b"short".to_vec(),
        f.example.as_bytes().to_vec(),
    ] {
        assert_eq!(code(f.status(&id).unwrap_err()), ErrorCode::ItemNotFound);
        assert_eq!(code(f.cancel(&id).unwrap_err()), ErrorCode::ItemNotFound);
    }
}

/// Another device of the vault: the phone.
const PHONE: [u8; 16] = [9; 16];

#[test]
fn a_user_interface_sees_what_waits_and_is_known_to_be_there() {
    let mut f = Fixture::new();
    assert!(!f.agents.approver());
    let first = f.request(EXAMPLE, None).unwrap();
    assert!(!first.approver, "nobody asked yet");
    let shown = f.pending();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].request_id, first.request_id);
    assert_eq!(shown[0].title, "Example");
    assert!(shown[0].approver);
    // Someone is there for three seconds after asking.
    assert!(f.status(&first.request_id).unwrap().approver);
    f.advance(APPROVER_MS - 1);
    assert!(f.agents.approver());
    f.advance(1);
    assert!(!f.agents.approver());
    assert!(!f.status(&first.request_id).unwrap().approver);

    // Approved and unused requests are shown too, the newest first; ended
    // ones are not.
    f.decide(&first.request_id, true, true).unwrap();
    f.advance(1000);
    let second = f.request(EXAMPLE, None).unwrap();
    let shown: Vec<_> = f.pending().into_iter().map(|s| s.request_id).collect();
    assert_eq!(shown, [second.request_id.clone(), first.request_id.clone()]);
    f.cancel(&first.request_id).unwrap();
    let shown: Vec<_> = f.pending().into_iter().map(|s| s.request_id).collect();
    assert_eq!(shown, [second.request_id]);

    // Asked before the vault is even opened: nothing to show.
    let mut fresh = Agents::with_clock(Clock::system());
    let response::Body::AgentRequestList(list) = fresh.pending(None).unwrap() else {
        panic!("not a list of requests");
    };
    assert!(list.requests.is_empty());
    assert!(fresh.approver());
}

#[test]
fn approving_grants_two_minutes_and_counts_as_the_users_doing() {
    let mut f = Fixture::new();
    f.set_auto_lock(Duration::from_secs(300));
    f.advance(200_000);
    let state = f.request(EXAMPLE, None).unwrap();
    f.advance(80_000);
    assert!(f.may_approve(&state.request_id).unwrap());
    let approved = f.decide(&state.request_id, true, true).unwrap();
    assert_eq!(approved.state(), proto::AgentState::Approved);
    assert_eq!(approved.decided_ms, f.time());
    assert_eq!(approved.decided_by, f.this_device());
    assert_eq!(approved.remaining_ms, GRANT_MS);

    // More than five minutes after the user last used the vault before the
    // approval: the approval counted, and the grant is still there.
    f.advance(100_000);
    let status = f.status(&state.request_id).unwrap();
    assert_eq!(status.state(), proto::AgentState::Approved);
    assert_eq!(status.remaining_ms, GRANT_MS - 100_000);
    let record = f.record(&state.request_id);
    assert_eq!(record.state(), AgentState::Approved);
    assert_eq!(record.decided_by, f.this_device());
    // Nothing more to approve, and nobody is asked again.
    assert!(!f.may_approve(&state.request_id).unwrap());

    // Unused, it runs out two minutes after the approval; an approved
    // request holds off nothing.
    f.advance(GRANT_MS - 100_000);
    let status = f.status(&state.request_id).unwrap();
    assert_eq!(status.state(), proto::AgentState::Expired);
    assert_eq!(status.ended_ms, approved.decided_ms + GRANT_MS);
    f.request(EXAMPLE, None).unwrap();
}

#[test]
fn an_approval_needs_the_user_verified() {
    let mut f = Fixture::new();
    let state = f.request(EXAMPLE, None).unwrap();
    let unchanged = f.decide(&state.request_id, true, false).unwrap();
    assert_eq!(unchanged.state(), proto::AgentState::Pending);
    assert_eq!(unchanged.decided_ms, 0);
    assert_eq!(f.record(&state.request_id).state(), AgentState::Pending);
    // Not another device's either.
    let theirs = f.received_by(&PHONE, START);
    let unchanged = f.decide(theirs.as_bytes(), true, false).unwrap();
    assert_eq!(unchanged.decided_ms, 0);
    assert!(f.decisions().is_empty());
}

#[test]
fn denying_ends_the_request_and_holds_off_the_next() {
    let mut f = Fixture::new();
    let state = f.request(EXAMPLE, None).unwrap();
    f.advance(5000);
    let denied = f.decide(&state.request_id, false, false).unwrap();
    assert_eq!(denied.state(), proto::AgentState::Denied);
    assert_eq!(denied.decided_ms, START + 5000);
    assert_eq!(denied.ended_ms, START + 5000);
    assert_eq!(denied.decided_by, f.this_device());
    assert_eq!(f.record(&state.request_id).state(), AgentState::Denied);
    assert_eq!(code(f.request(EXAMPLE, None).unwrap_err()), ErrorCode::Busy);
    f.advance(COOL_DOWN_MS);
    f.request(EXAMPLE, None).unwrap();
}

#[test]
fn what_ended_cannot_be_decided() {
    let mut f = Fixture::new();
    let state = f.request(EXAMPLE, None).unwrap();
    f.advance(ANSWER_MS);
    assert!(!f.may_approve(&state.request_id).unwrap());
    for approve in [true, false] {
        let after = f.decide(&state.request_id, approve, approve).unwrap();
        assert_eq!(after.state(), proto::AgentState::Expired);
        assert_eq!(after.decided_ms, 0);
    }
    for id in [
        vec![7; 16],
        b"short".to_vec(),
        f.example.as_bytes().to_vec(),
    ] {
        assert_eq!(
            code(f.may_approve(&id).unwrap_err()),
            ErrorCode::ItemNotFound
        );
        assert_eq!(
            code(f.decide(&id, false, false).unwrap_err()),
            ErrorCode::ItemNotFound
        );
    }
    // Locked, nothing is decided.
    let mut f = Fixture::new();
    let state = f.request(EXAMPLE, None).unwrap();
    f.agents.lock(&mut f.vault);
    f.vault.lock_all();
    assert_eq!(
        code(f.may_approve(&state.request_id).unwrap_err()),
        ErrorCode::Locked
    );
    assert_eq!(
        code(f.decide(&state.request_id, true, true).unwrap_err()),
        ErrorCode::Locked
    );
}

#[test]
fn a_request_another_device_received_is_answered_with_a_decision() {
    let mut f = Fixture::new();
    let theirs = f.received_by(&PHONE, START);
    f.advance(30_000);
    assert!(f.may_approve(theirs.as_bytes()).unwrap());
    let state = f.decide(theirs.as_bytes(), true, true).unwrap();
    // The device that received it follows when sync brings the decision.
    assert_eq!(state.state(), proto::AgentState::Pending);
    assert_eq!(state.decided_ms, START + 30_000);
    assert_eq!(state.decided_by, f.this_device());
    assert_eq!(state.remaining_ms, ANSWER_MS - 30_000);
    assert_eq!(state.device_id, PHONE);
    let decisions = f.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].request_item_id, theirs.as_bytes());
    assert_eq!(decisions[0].verdict(), AgentVerdict::Approve);
    assert_eq!(decisions[0].decided_ms, START + 30_000);
    assert_eq!(decisions[0].device_id, f.this_device());
    // Their record is theirs to change.
    assert_eq!(f.record(theirs.as_bytes()).state(), AgentState::Pending);
    // Decided once: not again.
    assert!(!f.may_approve(theirs.as_bytes()).unwrap());
    f.decide(theirs.as_bytes(), false, false).unwrap();
    assert_eq!(f.decisions().len(), 1);

    // Two minutes after it was made, by this device's clock, it is too late.
    let old = f.received_by(&PHONE, f.time() - ANSWER_MS);
    assert!(!f.may_approve(old.as_bytes()).unwrap());
    f.decide(old.as_bytes(), false, false).unwrap();
    // A record this device left from before its daemon started is not
    // another device's to decide on.
    let this_device = f.this_device();
    let left = f.received_by(&this_device, f.time());
    assert!(!f.may_approve(left.as_bytes()).unwrap());
    f.decide(left.as_bytes(), true, true).unwrap();
    assert_eq!(f.decisions().len(), 1);
}

#[test]
fn decisions_that_sync_brings_are_followed() {
    let mut f = Fixture::new();
    // Approved on the phone.
    let first = f.request(EXAMPLE, None).unwrap();
    f.advance(10_000);
    let approval = f.decision(&first.request_id, AgentVerdict::Approve, &PHONE);
    let unrelated = f.example;
    f.agents.synced(&mut f.vault, &[unrelated, approval]);
    let state = f.status(&first.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Approved);
    assert_eq!(state.decided_by, PHONE);
    assert_eq!(state.decided_ms, START + 10_000);
    assert_eq!(state.remaining_ms, GRANT_MS);
    assert_eq!(f.record(&first.request_id).state(), AgentState::Approved);
    // Revoked on the phone.
    let revocation = f.decision(&first.request_id, AgentVerdict::Revoke, &PHONE);
    f.agents.synced(&mut f.vault, &[revocation]);
    let state = f.status(&first.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Revoked);
    // A decision on what ended changes nothing.
    let again = f.decision(&first.request_id, AgentVerdict::Approve, &PHONE);
    f.agents.synced(&mut f.vault, &[again]);
    let state = f.status(&first.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Revoked);

    // Denied on the phone: ended, and the next waits a minute.
    let second = f.request(EXAMPLE, None).unwrap();
    let denial = f.decision(&second.request_id, AgentVerdict::Deny, &PHONE);
    f.agents.synced(&mut f.vault, &[denial]);
    let state = f.status(&second.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Denied);
    assert_eq!(state.decided_by, PHONE);
    assert_eq!(code(f.request(EXAMPLE, None).unwrap_err()), ErrorCode::Busy);

    // Too late by this device's clock: not followed.
    f.advance(COOL_DOWN_MS);
    let third = f.request(EXAMPLE, None).unwrap();
    f.advance(ANSWER_MS);
    let late = f.decision(&third.request_id, AgentVerdict::Approve, &PHONE);
    f.agents.synced(&mut f.vault, &[late]);
    let state = f.status(&third.request_id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Expired);
}

#[test]
fn the_audit_log_tells_every_device_newest_first() {
    let mut f = Fixture::new();
    let theirs = f.received_by(&PHONE, START - 60_000);
    let mine = f.request(EXAMPLE, None).unwrap();
    f.decide(theirs.as_bytes(), false, false).unwrap();
    f.advance(1000);

    let log = f.log(0);
    let ids: Vec<_> = log.iter().map(|state| state.request_id.clone()).collect();
    assert_eq!(ids, [mine.request_id.clone(), theirs.as_bytes().to_vec()]);
    // This daemon's request, as it stands.
    assert_eq!(log[0].state(), proto::AgentState::Pending);
    assert_eq!(log[0].remaining_ms, ANSWER_MS - 1000);
    assert_eq!(log[0].agent, "claude-code 2.1.0");
    assert_eq!(
        (log[0].title.as_str(), log[0].username.as_str()),
        ("Example", "dave")
    );
    assert_eq!(log[0].device_id, f.this_device());
    // The other device's, with the decision made here: denied, it is over
    // for the user before that device learns it.
    assert_eq!(log[1].state(), proto::AgentState::Denied);
    assert_eq!(log[1].decided_by, f.this_device());
    assert_eq!(log[1].decided_ms, START);
    assert_eq!(log[1].ended_ms, START);
    assert_eq!(log[1].device_id, PHONE);

    assert_eq!(f.log(1).len(), 1);
}

impl Fixture {
    /// What the extension's bridge gets when a tab's frame shows a sign-in
    /// form: the request and the first page to open, if ZeroPass starts.
    fn start(&mut self, origin: &str, top: &str) -> Option<(Vec<u8>, String)> {
        let request = proto::BridgeAgentStart {
            origin: origin.into(),
            top_origin: top.into(),
        };
        match self.agents.start(&mut self.vault, &request).unwrap() {
            response::Body::Done(_) => None,
            response::Body::BridgeAgentRun(run) => Some((run.request_id, run.url)),
            _ => panic!("neither a page nor nothing"),
        }
    }

    /// The next page to open, after one without a sign-in form.
    fn next(&mut self, id: &[u8], link: &str) -> Option<String> {
        let request = proto::BridgeAgentNext {
            request_id: id.to_vec(),
            link: link.into(),
        };
        match self.agents.next(&mut self.vault, &request).unwrap() {
            response::Body::Done(_) => None,
            response::Body::BridgeAgentRun(run) => {
                assert_eq!(run.request_id, id);
                Some(run.url)
            }
            _ => panic!("neither a page nor nothing"),
        }
    }

    /// What the extension's bridge gets for a sign-in form of a frame.
    fn fill(
        &mut self,
        id: &[u8],
        origin: &str,
        top: &str,
        password: bool,
    ) -> Option<(String, String)> {
        let request = proto::BridgeAgentFill {
            origin: origin.into(),
            top_origin: top.into(),
            password,
            request_id: id.to_vec(),
        };
        match self.agents.fill(&mut self.vault, &request).unwrap() {
            response::Body::Done(_) => None,
            response::Body::BridgeCredential(credential) => {
                Some((credential.username.clone(), credential.password.clone()))
            }
            _ => panic!("neither a login nor nothing"),
        }
    }

    /// The login whose one-time code may be filled, for the front.
    fn code_for(&mut self, id: &[u8], origin: &str, top: &str) -> Result<Vec<u8>, proto::Error> {
        let request = proto::BridgeAgentTotp {
            request_id: id.to_vec(),
            origin: origin.into(),
            top_origin: top.into(),
        };
        self.agents.code_for(&mut self.vault, &request)
    }

    /// The extension tells how signing in ended.
    fn finish(&mut self, id: &[u8], signed_in: bool, failure: &str) {
        let request = proto::BridgeAgentEnd {
            request_id: id.to_vec(),
            signed_in,
            failure: failure.into(),
        };
        assert!(matches!(
            self.agents.finish(&mut self.vault, &request).unwrap(),
            response::Body::Done(_)
        ));
    }

    /// A request for `origin`, approved by the user.
    fn approved(&mut self, origin: &str, login: Option<ItemId>) -> Vec<u8> {
        let id = self.request(origin, login).unwrap().request_id;
        self.decide(&id, true, true).unwrap();
        id
    }

    /// A request for `origin`, approved, that ZeroPass started to sign in
    /// for in a tab of it.
    fn started(&mut self, origin: &str, login: Option<ItemId>) -> Vec<u8> {
        let id = self.approved(origin, login);
        let page = Origin::of_url(origin).unwrap().to_string();
        let (started, _) = self.start(&page, "").unwrap();
        assert_eq!(started, id);
        id
    }
}

#[test]
fn zeropass_starts_in_a_tab_of_the_site_once_approved() {
    let mut f = Fixture::new();
    // Nothing before an approval, nor while the request waits.
    assert_eq!(f.start(EXAMPLE, ""), None);
    let id = f.request(EXAMPLE, None).unwrap().request_id;
    assert_eq!(f.start(EXAMPLE, ""), None);
    assert!(!f.agents.may_start(&mut f.vault, EXAMPLE, ""));
    f.decide(&id, true, true).unwrap();
    assert!(f.agents.may_start(&mut f.vault, EXAMPLE, ""));
    // Only in the top frame of a tab of the site.
    for (origin, top) in [
        (EXAMPLE, "https://other.example"),
        ("https://example.org", ""),
        ("https://example.com.evil.test", ""),
    ] {
        assert!(
            !f.agents.may_start(&mut f.vault, origin, top),
            "{origin} in {top}"
        );
        assert_eq!(f.start(origin, top), None, "{origin} in {top}");
    }
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::Approved);
    // Another host of the same site starts it, at the page the login was
    // saved for (here, the site's first page).
    let (started, url) = f.start("https://www.example.com", "").unwrap();
    assert_eq!(started, id);
    assert_eq!(url, "https://example.com/");
    let state = f.status(&id).unwrap();
    assert_eq!(state.state(), proto::AgentState::SigningIn);
    assert_eq!(state.remaining_ms, RUN_MS);
    let record = f.record(&id);
    assert_eq!(record.state(), AgentState::SigningIn);
    assert_eq!(record.started_ms, f.time());
    // Once.
    assert_eq!(f.start(EXAMPLE, ""), None);
    assert!(!f.agents.may_start(&mut f.vault, EXAMPLE, ""));
    // The agent can no longer take it back: what is filled cannot be.
    assert_eq!(f.cancel(&id).unwrap().state(), proto::AgentState::SigningIn);
}

#[test]
fn the_pages_to_open_come_in_order_once_each() {
    // The saved page, a link to sign in that it shows, the page the agent
    // named: without their fragments, the agent's without its query.
    let mut f = Fixture::new();
    let id = f
        .request(
            "https://github.com/session?return_to=%2Fsettings#top",
            Some(f.github_bob),
        )
        .unwrap()
        .request_id;
    f.decide(&id, true, true).unwrap();
    let (_, url) = f.start("https://github.com", "").unwrap();
    assert_eq!(url, "https://github.com/login");
    assert_eq!(
        f.next(&id, "https://github.com/signin?client=web#main")
            .as_deref(),
        Some("https://github.com/signin?client=web")
    );
    // A link only from the saved page.
    assert_eq!(
        f.next(&id, "https://github.com/elsewhere").as_deref(),
        Some("https://github.com/session")
    );
    assert_eq!(f.next(&id, ""), None);
    assert_eq!(f.next(&id, "https://github.com/again"), None);

    // A link that may not be followed is passed over for the agent's page.
    for link in [
        "https://evil.example/login",
        "https://github.com.evil.example/login",
        "javascript:alert(1)",
        "https://github.com/settings/delete-account",
        "https://github.com/login",
    ] {
        let mut f = Fixture::new();
        let id = f
            .request("https://github.com/session", Some(f.github_bob))
            .unwrap()
            .request_id;
        f.decide(&id, true, true).unwrap();
        f.start("https://github.com", "").unwrap();
        assert_eq!(
            f.next(&id, link).as_deref(),
            Some("https://github.com/session"),
            "{link}"
        );
    }

    // The agent's page is not offered if it does something else, is the
    // site's first page, or is the saved page.
    for named in [
        "https://github.com/account/delete",
        "https://github.com/settings/security",
        "https://github.com/sessions/sudo",
        "https://github.com/login/oauth/authorize",
        "https://github.com/user/confirm-password",
        "https://github.com/",
        "https://github.com/login#again",
    ] {
        let mut f = Fixture::new();
        let id = f.request(named, Some(f.github_bob)).unwrap().request_id;
        f.decide(&id, true, true).unwrap();
        f.start("https://github.com", "").unwrap();
        assert_eq!(f.next(&id, ""), None, "{named}");
    }

    // A login saved for another host of the site: that host's page.
    let mut f = Fixture::new();
    let id = f.approved("https://www.github.com/signin", Some(f.github_alice));
    let (_, url) = f.start("https://www.github.com", "").unwrap();
    assert_eq!(url, "https://github.com/");
    assert_eq!(
        f.next(&id, "").as_deref(),
        Some("https://www.github.com/signin")
    );
}

#[test]
fn the_password_and_the_code_are_given_once_to_a_top_frame_of_the_login() {
    let mut f = Fixture::new();
    let approved = f.approved(EXAMPLE, None);
    // Not before ZeroPass started.
    assert_eq!(f.fill(&approved, EXAMPLE, "", true), None);
    let (id, _) = f.start(EXAMPLE, "").unwrap();
    // Not into a frame, a page the login does not belong to, or for another
    // request.
    for (origin, top) in [
        (EXAMPLE, "https://www.example.com"),
        ("https://example.org", ""),
        ("https://example.com.evil.test", ""),
    ] {
        assert_eq!(f.fill(&id, origin, top, true), None, "{origin} in {top}");
        assert_eq!(
            code(f.code_for(&id, origin, top).unwrap_err()),
            ErrorCode::Denied
        );
    }
    let not_a_request = f.example;
    assert_eq!(f.fill(not_a_request.as_bytes(), EXAMPLE, "", true), None);
    // The code only after the password.
    assert_eq!(
        code(f.code_for(&id, EXAMPLE, "").unwrap_err()),
        ErrorCode::Denied
    );
    // The user name as often as asked for; the password once.
    assert_eq!(
        f.fill(&id, EXAMPLE, "", false),
        Some(("dave".into(), String::new()))
    );
    assert_eq!(
        f.fill(&id, "https://www.example.com", "", true),
        Some(("dave".into(), SECRET.into()))
    );
    assert_eq!(f.fill(&id, EXAMPLE, "", true), None);
    assert_eq!(
        f.fill(&id, EXAMPLE, "", false),
        Some(("dave".into(), String::new()))
    );
    // The code once.
    assert_eq!(f.code_for(&id, EXAMPLE, "").unwrap(), f.example.as_bytes());
    assert_eq!(
        code(f.code_for(&id, EXAMPLE, "").unwrap_err()),
        ErrorCode::Denied
    );
    // Malformed origins are refused, not matched.
    let request = proto::BridgeAgentFill {
        origin: "not an origin".into(),
        top_origin: String::new(),
        password: true,
        request_id: id.clone(),
    };
    assert_eq!(
        code(f.agents.fill(&mut f.vault, &request).unwrap_err()),
        ErrorCode::BadRequest
    );
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::SigningIn);
}

#[test]
fn how_signing_in_ended_is_recorded() {
    let mut f = Fixture::new();
    let id = f.started(EXAMPLE, None);
    f.fill(&id, EXAMPLE, "", true).unwrap();
    f.advance(5_000);
    f.finish(&id, true, "");
    let state = f.status(&id).unwrap();
    assert_eq!(state.state(), proto::AgentState::SignedIn);
    assert_eq!((state.ended_ms, state.failure.as_str()), (f.time(), ""));
    assert_eq!(f.record(&id).state(), AgentState::SignedIn);
    // Over: nothing more is given, and what follows changes nothing.
    assert_eq!(f.fill(&id, EXAMPLE, "", false), None);
    assert_eq!(f.next(&id, ""), None);
    f.finish(&id, false, "rejected");
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::SignedIn);
    // Nothing is held off.
    f.request(EXAMPLE, None).unwrap();

    for (told, recorded) in [
        ("rejected", "rejected"),
        ("no_form", "no_form"),
        ("needs_user", "needs_user"),
        ("not_sent", "not_sent"),
        ("left", "left"),
        ("timeout", "timeout"),
        ("<script>", "rejected"),
        ("", "rejected"),
    ] {
        let mut f = Fixture::new();
        let id = f.started(EXAMPLE, None);
        f.finish(&id, false, told);
        let state = f.status(&id).unwrap();
        assert_eq!(state.state(), proto::AgentState::Failed);
        assert_eq!(state.failure, recorded);
        let record = f.record(&id);
        assert_eq!(
            (record.state(), record.failure.as_str()),
            (AgentState::Failed, recorded)
        );
        assert_eq!(f.log(1)[0].failure, recorded);
    }
}

#[test]
fn signing_in_ends_with_its_time_the_lock_or_the_user() {
    // Three minutes after it started.
    let mut f = Fixture::new();
    f.keep_unlocked();
    let id = f.started(EXAMPLE, None);
    f.advance(RUN_MS - 1);
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::SigningIn);
    f.advance(1);
    let state = f.status(&id).unwrap();
    assert_eq!(
        (state.state(), state.failure.as_str()),
        (proto::AgentState::Failed, "timeout")
    );
    assert_eq!(f.fill(&id, EXAMPLE, "", true), None);

    // The password domain locked.
    let mut f = Fixture::new();
    let id = f.started(EXAMPLE, None);
    f.agents.lock(&mut f.vault);
    f.vault.lock(DomainId::Password);
    let request = proto::BridgeAgentFill {
        origin: EXAMPLE.into(),
        top_origin: String::new(),
        password: true,
        request_id: id.clone(),
    };
    assert_eq!(
        code(f.agents.fill(&mut f.vault, &request).unwrap_err()),
        ErrorCode::Locked
    );
    f.vault.unlock_password(PASSWORD).unwrap();
    assert_eq!(f.fill(&id, EXAMPLE, "", true), None);
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::Revoked);

    // Revoked by the user.
    let mut f = Fixture::new();
    let id = f.started(EXAMPLE, None);
    f.revoke(&id).unwrap();
    assert_eq!(f.fill(&id, EXAMPLE, "", true), None);
    assert_eq!(
        code(f.code_for(&id, EXAMPLE, "").unwrap_err()),
        ErrorCode::Denied
    );
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::Revoked);
    assert_eq!(f.record(&id).state(), AgentState::Revoked);
}

#[test]
fn an_approval_not_used_in_time_expires() {
    let mut f = Fixture::new();
    f.keep_unlocked();
    let id = f.approved(EXAMPLE, None);
    f.advance(GRANT_MS - 1);
    assert!(f.agents.may_start(&mut f.vault, EXAMPLE, ""));
    f.advance(1);
    assert!(!f.agents.may_start(&mut f.vault, EXAMPLE, ""));
    assert_eq!(f.start(EXAMPLE, ""), None);
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::Expired);

    // Cancelled by the agent before it started.
    let mut f = Fixture::new();
    let id = f.approved(EXAMPLE, None);
    f.cancel(&id).unwrap();
    assert_eq!(f.start(EXAMPLE, ""), None);
}

#[test]
fn a_login_changed_since_the_approval_is_read_again() {
    // No longer of this site.
    let mut f = Fixture::new();
    let id = f.started(EXAMPLE, Some(f.example));
    let mut moved = login("Example", "dave", "https://example.org");
    moved.password = "moved".into();
    f.vault.update(f.example, moved).unwrap();
    assert_eq!(f.fill(&id, EXAMPLE, "", true), None);

    // A new password is the one filled in.
    let mut f = Fixture::new();
    let id = f.started(EXAMPLE, Some(f.example));
    let mut changed = login("Example", "dave", EXAMPLE);
    changed.password = "the new password".into();
    f.vault.update(f.example, changed).unwrap();
    assert_eq!(
        f.fill(&id, EXAMPLE, "", true),
        Some(("dave".into(), "the new password".into()))
    );

    // Deleted after the approval: ZeroPass starts at the page the agent
    // named, if any, and fills nothing.
    let mut f = Fixture::new();
    let id = f.approved("https://example.com/sign-in", Some(f.example));
    f.vault.delete::<Password>(f.example).unwrap();
    let (_, url) = f.start(EXAMPLE, "").unwrap();
    assert_eq!(url, "https://example.com/sign-in");
    assert_eq!(f.fill(&id, EXAMPLE, "", true), None);
    let mut f = Fixture::new();
    let id = f.approved(EXAMPLE, Some(f.example));
    f.vault.delete::<Password>(f.example).unwrap();
    assert_eq!(f.start(EXAMPLE, ""), None);
    let state = f.status(&id).unwrap();
    assert_eq!(
        (state.state(), state.failure.as_str()),
        (proto::AgentState::Failed, "no_form")
    );
}

#[test]
fn signing_in_for_an_agent_does_not_keep_the_vault_unlocked() {
    let mut f = Fixture::new();
    f.set_auto_lock(Duration::from_secs(300));
    let id = f.approved(EXAMPLE, None);
    // The approval was the user's last activity.
    f.advance(GRANT_MS - 1_000);
    f.agents.may_start(&mut f.vault, EXAMPLE, "");
    f.start(EXAMPLE, "").unwrap();
    f.next(&id, "");
    f.fill(&id, EXAMPLE, "", false).unwrap();
    f.fill(&id, EXAMPLE, "", true).unwrap();
    f.code_for(&id, EXAMPLE, "").unwrap();
    f.finish(&id, true, "");
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::SignedIn);
    f.advance(300_000 - GRANT_MS + 1_000 - 1);
    assert!(f.vault.is_unlocked(DomainId::Password));
    f.advance(1);
    assert!(!f.vault.is_unlocked(DomainId::Password));
}

impl Fixture {
    fn revoke(&mut self, id: &[u8]) -> Result<(), proto::Error> {
        match self.agents.revoke(&mut self.vault, id)? {
            response::Body::Done(_) => Ok(()),
            _ => panic!("not done"),
        }
    }
}

#[test]
fn revoking_ends_a_request_at_once() {
    // An approved request: ZeroPass does not start; nothing is held off.
    let mut f = Fixture::new();
    let id = f.approved(EXAMPLE, None);
    f.revoke(&id).unwrap();
    assert_eq!(f.start(EXAMPLE, ""), None);
    let state = f.status(&id).unwrap();
    assert_eq!(state.state(), proto::AgentState::Revoked);
    assert_eq!(state.ended_ms, f.time());
    assert_eq!(f.record(&id).state(), AgentState::Revoked);
    f.request(EXAMPLE, None).unwrap();

    // A waiting request: the next one waits a minute, as after a denial.
    let mut f = Fixture::new();
    let id = f.request(EXAMPLE, None).unwrap().request_id;
    f.revoke(&id).unwrap();
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::Revoked);
    assert!(f.pending().is_empty());
    assert_eq!(code(f.request(EXAMPLE, None).unwrap_err()), ErrorCode::Busy);
    f.advance(COOL_DOWN_MS);
    f.request(EXAMPLE, None).unwrap();

    // What ended stays as it ended.
    let mut f = Fixture::new();
    let id = f.started(EXAMPLE, None);
    f.finish(&id, true, "");
    f.revoke(&id).unwrap();
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::SignedIn);
    assert!(f.decisions().is_empty());

    // An identifier no request has.
    let example = f.example.as_bytes().to_vec();
    assert_eq!(
        code(f.revoke(&example).unwrap_err()),
        ErrorCode::ItemNotFound
    );
    assert_eq!(
        code(f.revoke(&[1, 2, 3]).unwrap_err()),
        ErrorCode::ItemNotFound
    );
}

#[test]
fn a_request_another_device_received_is_revoked_with_a_decision() {
    let mut f = Fixture::new();
    let theirs = f.received_by(&PHONE, START);
    f.advance(10_000);
    f.revoke(theirs.as_bytes()).unwrap();
    let decisions = f.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].request_item_id, theirs.as_bytes());
    assert_eq!(decisions[0].verdict(), AgentVerdict::Revoke);
    assert_eq!(decisions[0].device_id, f.this_device());
    // The log tells it revoked, before that device learns it.
    let told = |f: &mut Fixture, id: &ItemId| {
        f.log(0)
            .into_iter()
            .find(|state| state.request_id == id.as_bytes())
            .unwrap()
    };
    let state = told(&mut f, &theirs);
    assert_eq!(state.state(), proto::AgentState::Revoked);
    assert_eq!(state.ended_ms, f.time());
    // So is one approved here, then revoked.
    let approved = f.received_by(&PHONE, f.time());
    f.decide(approved.as_bytes(), true, true).unwrap();
    assert_eq!(told(&mut f, &approved).state(), proto::AgentState::Pending);
    f.revoke(approved.as_bytes()).unwrap();
    let state = told(&mut f, &approved);
    assert_eq!(state.state(), proto::AgentState::Revoked);
    assert_eq!(state.decided_by, f.this_device());
    assert_eq!(f.decisions().len(), 3);
    // Revoked once is enough; nor is a denied one revoked.
    f.revoke(theirs.as_bytes()).unwrap();
    let denied = f.received_by(&PHONE, f.time());
    f.decide(denied.as_bytes(), false, false).unwrap();
    f.revoke(denied.as_bytes()).unwrap();
    assert_eq!(f.decisions().len(), 4);
    assert_eq!(told(&mut f, &denied).state(), proto::AgentState::Denied);
    // Too old to be open, by this device's clock.
    let old = f.received_by(&PHONE, f.time() - ANSWER_MS - GRANT_MS - RUN_MS);
    f.revoke(old.as_bytes()).unwrap();
    assert_eq!(f.decisions().len(), 4);
}

#[test]
fn revoking_everything_ends_what_is_open_on_every_device() {
    let mut f = Fixture::new();
    f.keep_unlocked();
    // Here: one signed in, one signing in, one approved.
    let used = f.started(EXAMPLE, None);
    f.finish(&used, true, "");
    let signing_in = f.started("https://github.com/login", Some(f.github_bob));
    let approved = f.approved(EXAMPLE, None);
    // Elsewhere: one waiting, one approved there, one ended there.
    let waiting = f.received_by(&PHONE, f.time());
    let mut record = f.record(waiting.as_bytes());
    record.state = AgentState::Approved as i32;
    record.decided_ms = f.time();
    let approved_there = f.vault.insert(record.clone()).unwrap();
    record.state = AgentState::Used as i32;
    let used_there = f.vault.insert(record).unwrap();

    f.revoke(&[]).unwrap();
    assert_eq!(
        f.status(&approved).unwrap().state(),
        proto::AgentState::Revoked
    );
    assert_eq!(
        f.status(&signing_in).unwrap().state(),
        proto::AgentState::Revoked
    );
    assert_eq!(
        f.status(&used).unwrap().state(),
        proto::AgentState::SignedIn
    );
    assert_eq!(f.fill(&signing_in, "https://github.com", "", true), None);
    assert_eq!(f.start(EXAMPLE, ""), None);
    let mut revoked: Vec<Vec<u8>> = f
        .decisions()
        .into_iter()
        .filter(|decision| decision.verdict() == AgentVerdict::Revoke)
        .map(|decision| decision.request_item_id.clone())
        .collect();
    revoked.sort();
    let mut expected = vec![
        waiting.as_bytes().to_vec(),
        approved_there.as_bytes().to_vec(),
    ];
    expected.sort();
    assert_eq!(revoked, expected);
    assert!(!revoked.contains(&used_there.as_bytes().to_vec()));
    // Nothing open: revoking everything again changes nothing.
    f.revoke(&[]).unwrap();
    assert_eq!(f.decisions().len(), 2);
}

#[test]
fn the_device_that_received_a_request_follows_its_revocation() {
    let mut f = Fixture::new();
    let id = f.approved(EXAMPLE, None);
    let item = convert::item_id(&id).unwrap();
    let decision = f.decision(&id, AgentVerdict::Revoke, &PHONE);
    f.agents.synced(&mut f.vault, &[decision]);
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::Revoked);
    assert_eq!(f.start(EXAMPLE, ""), None);
    assert_eq!(f.record(item.as_bytes()).state(), AgentState::Revoked);

    // While ZeroPass signs in, too.
    let mut f = Fixture::new();
    let id = f.started(EXAMPLE, None);
    let decision = f.decision(&id, AgentVerdict::Revoke, &PHONE);
    f.agents.synced(&mut f.vault, &[decision]);
    assert_eq!(f.status(&id).unwrap().state(), proto::AgentState::Revoked);
    assert_eq!(f.fill(&id, EXAMPLE, "", true), None);
}

#[test]
fn revoking_needs_the_vault_unlocked() {
    let mut f = Fixture::new();
    f.vault.lock(DomainId::Password);
    assert_eq!(code(f.revoke(&[]).unwrap_err()), ErrorCode::Locked);
}
