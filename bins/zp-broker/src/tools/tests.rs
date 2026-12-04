//! The tools against a stand-in for the vault daemon.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use zp_ipc::proto::BridgeLogin;

use super::*;
use crate::fake::{Fake, Started, remote, state};

const AGENT: &str = "claude-code 2.1.0";

fn quick() -> Timing {
    Timing {
        wait: Duration::from_millis(200),
        poll: Duration::from_millis(5),
    }
}

fn call(params: Value) -> Call {
    Call::read(&params).unwrap()
}

fn run(fake: &Fake, timing: Timing, call: &Call) -> Result<Value, ToolError> {
    let tools = Tools {
        daemon: fake,
        timing,
        app: &Started::default(),
        agent: AGENT,
    };
    tools.run(call, &AtomicBool::new(false)).unwrap()
}

fn list_logins(url: &str) -> Call {
    Call::ListLogins { url: url.into() }
}

fn request_login(login: Option<Vec<u8>>) -> Call {
    Call::RequestLogin {
        url: "https://github.com/login".into(),
        login,
    }
}

fn login_status() -> Call {
    Call::LoginStatus {
        request: vec![0xab; 16],
    }
}

fn cancel_login() -> Call {
    Call::CancelLogin {
        request: vec![0xab; 16],
    }
}

#[test]
fn arguments_are_read_strictly() {
    let id = "0123456789abcdef0123456789ABCDEF";
    assert_eq!(
        call(json!({ "name": "list_logins", "arguments": { "url": "https://github.com" } })),
        list_logins("https://github.com")
    );
    assert_eq!(
        call(
            json!({ "name": "request_login", "arguments": { "url": "github.com", "login_id": id } })
        ),
        Call::RequestLogin {
            url: "github.com".into(),
            login: Some(vec![
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ]),
        }
    );
    assert_eq!(
        call(json!({ "name": "login_status", "arguments": { "request_id": "ab".repeat(16) } })),
        login_status()
    );
    assert_eq!(
        call(json!({ "name": "cancel_login", "arguments": { "request_id": "ab".repeat(16) } })),
        cancel_login()
    );
    for wrong in [
        json!({}),
        json!({ "name": "get_password", "arguments": { "url": "https://github.com" } }),
        json!({ "name": "list_logins" }),
        json!({ "name": "list_logins", "arguments": [] }),
        json!({ "name": "list_logins", "arguments": { "url": 7 } }),
        json!({ "name": "list_logins", "arguments": { "url": "https://github.com", "all": true } }),
        json!({ "name": "request_login", "arguments": { "url": "https://github.com", "login_id": "1234" } }),
        json!({ "name": "request_login", "arguments": { "url": "https://github.com", "login_id": "g".repeat(32) } }),
        json!({ "name": "login_status", "arguments": {} }),
        json!({ "name": "cancel_login", "arguments": { "request_id": "é".repeat(16) } }),
    ] {
        assert!(Call::read(&wrong).is_err(), "{wrong}");
    }
}

#[test]
fn the_four_tools_are_defined_with_their_schemas() {
    let definitions = definitions();
    let tools = definitions.as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "list_logins",
            "request_login",
            "login_status",
            "cancel_login"
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], json!("object"), "{tool}");
        assert_eq!(tool["outputSchema"]["type"], json!("object"), "{tool}");
        let read_only = matches!(tool["name"].as_str(), Some("list_logins" | "login_status"));
        assert_eq!(
            tool["annotations"]["readOnlyHint"],
            json!(read_only),
            "{tool}"
        );
        assert!(!tool["description"].as_str().unwrap().is_empty());
    }
}

#[test]
fn logins_are_listed_by_origin_without_secrets() {
    let fake = Fake::new(|_| {
        Ok(response::Body::AgentLoginList(proto::AgentLoginList {
            origin: "https://github.com".into(),
            logins: vec![
                BridgeLogin {
                    item_id: vec![1; 16],
                    title: "GitHub".into(),
                    username: "alice".into(),
                    exact: true,
                },
                BridgeLogin {
                    item_id: vec![2; 16],
                    title: "GitHub Gist".into(),
                    username: "bob".into(),
                    exact: false,
                },
            ],
        }))
    });
    let listed = run(
        &fake,
        quick(),
        &list_logins("https://GitHub.com/login?next=%2F"),
    )
    .unwrap();
    assert_eq!(
        listed,
        json!({
            "site": "https://github.com",
            "logins": [
                { "login_id": "01".repeat(16), "title": "GitHub", "username": "alice", "match": "exact" },
                { "login_id": "02".repeat(16), "title": "GitHub Gist", "username": "bob", "match": "site" },
            ],
        })
    );
    // The daemon is given the origin only.
    let asked = fake.asked();
    let asked = asked.lock().unwrap();
    assert_eq!(
        asked.as_slice(),
        [request::Body::AgentLogins(proto::AgentLogins {
            origin: "https://github.com".into()
        })]
    );
}

#[test]
fn what_is_not_a_web_page_never_reaches_the_daemon() {
    let fake = Fake::new(|_| panic!("asked the daemon"));
    for url in [
        "javascript:alert(1)",
        "file:///C:/Users/alice/vault.zpvault",
        "https://alice:secret@github.com/",
        "",
    ] {
        for call in [
            list_logins(url),
            Call::RequestLogin {
                url: url.into(),
                login: None,
            },
        ] {
            let error = run(&fake, quick(), &call).unwrap_err();
            assert_eq!(error.kind, "invalid_url", "{url}");
        }
    }
}

#[test]
fn a_request_waits_for_the_users_answer() {
    let polls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&polls);
    let fake = Fake::new(move |body| match body {
        request::Body::AgentRequestLogin(_) => Ok(state(AgentState::Pending, 120_000)),
        request::Body::AgentRequestStatus(_) => {
            if counted.fetch_add(1, Ordering::SeqCst) < 3 {
                Ok(state(AgentState::Pending, 110_000))
            } else {
                Ok(state(AgentState::Approved, 107_400))
            }
        }
        other => panic!("{other:?}"),
    });
    let timing = Timing {
        wait: Duration::from_secs(10),
        poll: Duration::from_millis(5),
    };
    let told = run(&fake, timing, &request_login(Some(vec![0xcd; 16]))).unwrap();
    assert_eq!(told["state"], json!("approved"));
    assert_eq!(told["request_id"], json!("ab".repeat(16)));
    assert_eq!(told["login_id"], json!("cd".repeat(16)));
    assert_eq!(told["site"], json!("https://github.com"));
    assert_eq!(told["expires_in_seconds"], json!(108));
    let next = told["next_step"].as_str().unwrap();
    assert!(next.contains("https://github.com"), "{next}");
    assert!(next.contains("108 seconds"), "{next}");
    assert_eq!(polls.load(Ordering::SeqCst), 4);
    // The request names the agent and the login, and the origin only.
    let asked = fake.asked();
    let asked = asked.lock().unwrap();
    assert_eq!(
        asked[0],
        request::Body::AgentRequestLogin(proto::AgentRequestLogin {
            origin: "https://github.com".into(),
            item_id: vec![0xcd; 16],
            agent: AGENT.into(),
            page: "https://github.com/login".into(),
        })
    );
}

#[test]
fn the_status_waits_until_zeropass_has_signed_in() {
    // Approved, then signing in, then signed in: the status waits through
    // the first two, and the request only through the user's answer.
    let polls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&polls);
    let fake = Fake::new(move |_| {
        Ok(match counted.fetch_add(1, Ordering::SeqCst) {
            0..=2 => state(AgentState::Approved, 100_000),
            3..=5 => state(AgentState::SigningIn, 170_000),
            _ => state(AgentState::SignedIn, 0),
        })
    });
    let timing = Timing {
        wait: Duration::from_secs(10),
        poll: Duration::from_millis(5),
    };
    let told = run(&fake, timing, &login_status()).unwrap();
    assert_eq!(told["state"], json!("signed_in"));
    assert!(told.get("expires_in_seconds").is_none(), "{told}");
    assert!(told.get("failure").is_none(), "{told}");
    assert_eq!(polls.load(Ordering::SeqCst), 7);
    let fake = Fake::new(|_| Ok(state(AgentState::Approved, 100_000)));
    let told = run(&fake, timing, &request_login(None)).unwrap();
    assert_eq!(told["state"], json!("approved"));
    assert_eq!(fake.asked().lock().unwrap().len(), 1);
    // Signing in for longer than the wait: told so.
    let fake = Fake::new(|_| Ok(state(AgentState::SigningIn, 150_000)));
    let told = run(&fake, quick(), &login_status()).unwrap();
    assert_eq!(told["state"], json!("signing_in"));
    assert_eq!(told["expires_in_seconds"], json!(150));
    assert!(told["next_step"].as_str().unwrap().contains("login_status"));
}

#[test]
fn a_failure_is_told_with_its_reason_and_what_to_do() {
    for (reported, told_as, says) in [
        ("no_form", "no_form", "sign-in page"),
        ("rejected", "rejected", "did not accept"),
        ("needs_user", "needs_user", "finish signing in"),
        ("not_sent", "not_sent", "no way to send"),
        ("left", "left", "closed"),
        ("timeout", "timeout", "too long"),
        ("something new", "rejected", "did not accept"),
    ] {
        let response::Body::AgentRequestState(mut failed) = state(AgentState::Failed, 0) else {
            unreachable!()
        };
        failed.failure = reported.into();
        let told = request_state(&failed);
        assert_eq!(told["state"], json!("failed"));
        assert_eq!(told["failure"], json!(told_as), "{reported}");
        let next = told["next_step"].as_str().unwrap();
        assert!(next.contains(says), "{reported}: {next}");
        assert!(!next.contains(reported) || reported == told_as, "{next}");
    }
}

#[test]
fn waiting_ends_after_the_time_limit() {
    let fake = Fake::new(|_| Ok(state(AgentState::Pending, 100_000)));
    let started = Instant::now();
    let told = run(&fake, quick(), &request_login(None)).unwrap();
    assert!(started.elapsed() >= quick().wait);
    assert_eq!(told["state"], json!("pending"));
    assert_eq!(told["expires_in_seconds"], json!(100));
    assert!(told["next_step"].as_str().unwrap().contains("login_status"));
}

#[test]
fn an_answered_request_is_told_at_once() {
    let fake = Fake::new(|_| Ok(state(AgentState::Expired, 0)));
    let timing = Timing {
        wait: Duration::from_secs(60),
        poll: Duration::from_secs(60),
    };
    let started = Instant::now();
    let told = run(&fake, timing, &login_status()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(told["state"], json!("expired"));
    assert!(told.get("expires_in_seconds").is_none(), "{told}");
    assert_eq!(fake.asked().lock().unwrap().len(), 1);
}

#[test]
fn a_cancelled_wait_is_not_answered() {
    let fake = Fake::new(|_| Ok(state(AgentState::Pending, 100_000)));
    let tools = Tools {
        daemon: &fake,
        timing: Timing {
            wait: Duration::from_secs(60),
            poll: Duration::from_millis(5),
        },
        app: &Started::default(),
        agent: AGENT,
    };
    let cancelled = AtomicBool::new(false);
    let started = Instant::now();
    let outcome = thread::scope(|scope| {
        scope.spawn(|| {
            thread::sleep(Duration::from_millis(50));
            cancelled.store(true, Ordering::SeqCst);
        });
        tools.run(&login_status(), &cancelled)
    });
    assert!(outcome.is_none());
    assert!(started.elapsed() < Duration::from_secs(10));
    // The request itself was not taken back.
    let asked = fake.asked();
    assert!(
        !asked
            .lock()
            .unwrap()
            .iter()
            .any(|body| matches!(body, request::Body::AgentCancel(_)))
    );
}

#[test]
fn cancelling_tells_the_state_after() {
    let fake = Fake::new(|body| match body {
        request::Body::AgentCancel(cancel) => {
            assert_eq!(cancel.request_id, vec![0xab; 16]);
            Ok(state(AgentState::Cancelled, 0))
        }
        other => panic!("{other:?}"),
    });
    let told = run(&fake, quick(), &cancel_login()).unwrap();
    assert_eq!(told["state"], json!("cancelled"));
}

#[test]
fn failures_are_told_by_kind() {
    use proto::ErrorCode as Code;
    let cases = [
        (
            Failure::NotRunning,
            list_logins("https://github.com"),
            "not_running",
        ),
        (
            Failure::NoVault,
            list_logins("https://github.com"),
            "no_vault",
        ),
        (remote(Code::NoVault), login_status(), "no_vault"),
        (remote(Code::Locked), request_login(None), "locked"),
        (
            remote(Code::InvalidInput),
            request_login(None),
            "choose_login",
        ),
        (
            remote(Code::InvalidInput),
            request_login(Some(vec![1; 16])),
            "invalid_url",
        ),
        (
            remote(Code::InvalidInput),
            list_logins("https://github.com"),
            "invalid_url",
        ),
        (
            remote(Code::ItemNotFound),
            request_login(Some(vec![1; 16])),
            "no_login",
        ),
        (remote(Code::ItemNotFound), request_login(None), "no_login"),
        (
            remote(Code::ItemNotFound),
            login_status(),
            "unknown_request",
        ),
        (
            remote(Code::ItemNotFound),
            cancel_login(),
            "unknown_request",
        ),
        (remote(Code::Busy), request_login(None), "busy"),
        (
            remote(Code::RateLimited),
            request_login(None),
            "rate_limited",
        ),
        (
            remote(Code::RateLimited),
            list_logins("https://github.com"),
            "rate_limited",
        ),
        (
            remote(Code::Denied),
            list_logins("https://github.com"),
            "failed",
        ),
        (remote(Code::Internal), cancel_login(), "failed"),
        (
            Failure::Broken("C:\\Users\\alice".into()),
            login_status(),
            "failed",
        ),
    ];
    for (failure, call, kind) in cases {
        let fake = Fake::new(move |_| Err(failure.clone()));
        let error = run(&fake, quick(), &call).unwrap_err();
        assert_eq!(error.kind, kind, "{call:?}");
        // The daemon's words, which may name files, are not passed on.
        assert!(!error.message.contains("what the daemon says"), "{error:?}");
        assert!(!error.message.contains("alice"), "{error:?}");
    }
}

#[test]
fn an_unexpected_answer_is_not_passed_on() {
    let fake = Fake::new(|_| {
        Ok(response::Body::BridgeCredential(proto::BridgeCredential {
            username: "alice".into(),
            password: "hunter2-hunter2".into(),
        }))
    });
    for call in [
        list_logins("https://github.com"),
        request_login(None),
        login_status(),
    ] {
        let error = run(&fake, quick(), &call).unwrap_err();
        assert_eq!(error.kind, "failed");
        let result = tool_result(Err(error));
        assert!(!result.to_string().contains("hunter2"), "{result}");
    }
}

#[test]
fn results_carry_the_same_json_as_text_and_structure() {
    let structured = json!({ "site": "https://github.com", "logins": [] });
    let result = tool_result(Ok(structured.clone()));
    assert_eq!(result["isError"], json!(false));
    assert_eq!(result["structuredContent"], structured);
    assert_eq!(result["content"][0]["type"], json!("text"));
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), structured);

    let result = tool_result(Err(ToolError::new("locked", "ZeroPass is locked.")));
    assert_eq!(result["isError"], json!(true));
    assert!(result.get("structuredContent").is_none());
    assert_eq!(
        result["content"][0]["text"],
        json!("locked: ZeroPass is locked.")
    );
}

#[test]
fn every_state_comes_with_a_next_step() {
    for (current, name, expires) in [
        (AgentState::Pending, "pending", true),
        (AgentState::Approved, "approved", true),
        (AgentState::SigningIn, "signing_in", true),
        (AgentState::SignedIn, "signed_in", false),
        (AgentState::Failed, "failed", false),
        (AgentState::Used, "used", false),
        (AgentState::Denied, "denied", false),
        (AgentState::Expired, "expired", false),
        (AgentState::Cancelled, "cancelled", false),
        (AgentState::Revoked, "revoked", false),
    ] {
        let response::Body::AgentRequestState(reported) = state(current, 1500) else {
            unreachable!()
        };
        let told = request_state(&reported);
        assert_eq!(told["state"], json!(name));
        assert_eq!(told.get("expires_in_seconds").is_some(), expires, "{told}");
        if expires {
            assert_eq!(told["expires_in_seconds"], json!(2));
        }
        assert!(!told["next_step"].as_str().unwrap().is_empty());
        // Nothing of the login beyond its identifier.
        assert!(told.get("username").is_none() && told.get("title").is_none());
    }
}

fn run_with(fake: &Fake, app: &Started, call: &Call) -> Result<Value, ToolError> {
    let tools = Tools {
        daemon: fake,
        timing: quick(),
        app,
        agent: AGENT,
    };
    tools.run(call, &AtomicBool::new(false)).unwrap()
}

/// A request for GitHub as the daemon tells it, with or without someone
/// there to answer.
fn waiting(approver: bool) -> response::Body {
    let response::Body::AgentRequestState(mut told) = state(AgentState::Pending, 100_000) else {
        unreachable!()
    };
    told.approver = approver;
    response::Body::AgentRequestState(told)
}

#[test]
fn with_nobody_there_to_answer_the_desktop_application_is_started() {
    // Nobody at first; the application comes up and asks.
    let asked = Arc::new(AtomicUsize::new(0));
    let fake = {
        let asked = Arc::clone(&asked);
        Fake::new(move |_| {
            let first = asked.fetch_add(1, Ordering::SeqCst) == 0;
            Ok(waiting(!first))
        })
    };
    let app = Started::default();
    let told = run_with(&fake, &app, &request_login(None)).unwrap();
    assert_eq!(told["state"], json!("pending"));
    assert_eq!(app.count(), 1);

    // Someone is there: nothing is started.
    let fake = Fake::new(|_| Ok(waiting(true)));
    let app = Started::default();
    run_with(&fake, &app, &request_login(None)).unwrap();
    run_with(&fake, &app, &login_status()).unwrap();
    assert_eq!(app.count(), 0);
}

#[test]
fn a_locked_vault_starts_the_desktop_application_unless_one_is_there() {
    for there in [false, true] {
        let fake = Fake::new(move |body| match body {
            request::Body::Status(_) => Ok(response::Body::Status(proto::StatusReply {
                vault_exists: true,
                agent_approver: there,
                ..proto::StatusReply::default()
            })),
            _ => Err(remote(proto::ErrorCode::Locked)),
        });
        let app = Started::default();
        let error = run_with(&fake, &app, &request_login(None)).unwrap_err();
        assert_eq!(error.kind, "locked");
        assert_eq!(app.count(), usize::from(!there), "someone there: {there}");
        // Only a request to sign in calls the user.
        let app = Started::default();
        let error = run_with(&fake, &app, &list_logins("https://github.com")).unwrap_err();
        assert_eq!(error.kind, "locked");
        assert_eq!(app.count(), 0);
    }
}

#[test]
fn a_daemon_not_running_starts_the_desktop_application() {
    let fake = Fake::new(|_| Err(Failure::NotRunning));
    let app = Started::default();
    let error = run_with(&fake, &app, &request_login(None)).unwrap_err();
    assert_eq!(error.kind, "not_running");
    assert_eq!(app.count(), 1);
}
