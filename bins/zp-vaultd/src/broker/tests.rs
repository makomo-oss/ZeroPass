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
    fn record(&mut self, id: &[u8]) -> AgentRequest {
        let id = convert::item_id(id).unwrap();
        match &self.vault.get_content::<Password>(id).unwrap() {
            Content::AgentRequest(record) => record.clone(),
            _ => panic!("not the record of a request"),
        }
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
