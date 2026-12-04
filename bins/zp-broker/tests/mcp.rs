//! The broker against the real vault daemon: a vault made with the real
//! `zp-cli`, the real `zp-vaultd` (in its sandbox where there is one), and
//! the real `zp-broker` spoken to as an AI agent's client would.

#![allow(clippy::unwrap_used, reason = "test code may panic")]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Once;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const GITHUB_PASSWORD: &str = "github-secret-passphrase";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_zp-broker"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn program(name: &str) -> PathBuf {
    dir().join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

/// `cargo test -p zp-broker` builds only this package; the daemon and the
/// client that makes the vault are others (see `bins/zp-nmh/tests/bridge.rs`).
fn others_are_built() {
    static BUILT: Once = Once::new();
    BUILT.call_once(|| {
        // CI: `cargo nextest run --workspace` built every program already
        // (and the workflow the key agent);
        // building a different set here would link them again under the
        // daemons that other tests are running.
        if std::env::var_os("ZEROPASS_TEST_PROGRAMS_BUILT").is_some() {
            return;
        }
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["build", "--locked", "-p", "zp-vaultd", "-p", "zp-cli"]);
        if dir().file_name().is_some_and(|name| name == "release") {
            cargo.arg("--release");
        }
        let mut tries = 0;
        loop {
            let output = cargo.output().unwrap();
            if output.status.success() {
                return;
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            let in_use = stderr.contains("(os error 5)");
            tries += 1;
            if in_use && tries < 4 {
                thread::sleep(Duration::from_secs(2));
                continue;
            }
            let built = ["zp-vaultd", "zp-cli"]
                .iter()
                .all(|name| program(name).exists());
            assert!(in_use && built, "{stderr}");
            eprintln!("note: the other programs are in use; testing the ones already built");
            return;
        }
    });
}

/// Runs `zp-cli` on `vault`; each of `input` answers a prompt.
fn cli(vault: &Path, args: &[&str], input: &[&str]) -> String {
    let mut child = Command::new(program("zp-cli"))
        .arg("--vault")
        .arg(vault)
        .arg("--no-hardware-keystore")
        .args(args)
        .env_remove("ZEROPASS_VAULT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for line in input {
        writeln!(stdin, "{line}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "zp-cli {args:?}: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn added(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("added "))
        .unwrap()
        .trim()
        .to_owned()
}

/// Stops the vault's daemon when the test ends, whatever happens.
struct Daemon<'a>(&'a Path);

impl Drop for Daemon<'_> {
    fn drop(&mut self) {
        let _ = Command::new(program("zp-cli"))
            .arg("--vault")
            .arg(self.0)
            .args(["daemon", "stop"])
            .env_remove("ZEROPASS_VAULT")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// The broker, started as an MCP client starts it.
struct Broker {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    /// Everything the broker wrote, for the test to search.
    seen: String,
    next: u64,
}

impl Broker {
    fn start(vault: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zp-broker"))
            .arg("--no-app")
            .env("ZEROPASS_VAULT", vault)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
            seen: String::new(),
            next: 1,
        }
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    /// Sends a request; returns its identifier.
    fn ask(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next;
        self.next += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        id
    }

    /// The answer to request `id`.
    fn answer(&mut self, id: u64) -> Value {
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(90))
            .expect("the broker answers");
        self.seen.push_str(&line);
        self.seen.push('\n');
        let message: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(message["id"], json!(id), "{message}");
        message
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.ask(method, params);
        self.answer(id)
    }

    /// Calls a tool: its structured result, or the text of its error.
    fn tool(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        let reply = self.call(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        let result = &reply["result"];
        let text = result["content"][0]["text"].as_str().unwrap().to_owned();
        if result["isError"] == json!(true) {
            Err(text)
        } else {
            assert_eq!(
                serde_json::from_str::<Value>(&text).unwrap(),
                result["structuredContent"]
            );
            Ok(result["structuredContent"].clone())
        }
    }

    /// Closes its input and returns what it wrote to its log.
    fn finish(mut self) -> String {
        drop(self.stdin.take());
        let status = self.child.wait().unwrap();
        assert!(status.success());
        let mut log = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        log
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn kind(error: &str) -> &str {
    error.split(':').next().unwrap()
}

#[test]
fn an_agent_gets_logins_without_secrets_and_waits_for_the_user() {
    others_are_built();
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("broker.zpvault");
    let _daemon = Daemon(&vault);

    let mut broker = Broker::start(&vault);
    let initialized = broker.call(
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test-agent", "version": "1.0" },
        }),
    );
    assert_eq!(
        initialized["result"]["protocolVersion"],
        json!("2025-06-18")
    );
    broker.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    let tools = broker.call("tools/list", json!({}));
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 4);

    // No vault yet, and the broker does not start a daemon.
    let error = broker
        .tool("list_logins", json!({ "url": "https://github.com" }))
        .unwrap_err();
    assert_eq!(kind(&error), "no_vault", "{error}");

    cli(&vault, &["init"], &[PASSWORD, PASSWORD]);
    let github = added(&cli(
        &vault,
        &[
            "add",
            "login",
            "--title",
            "GitHub",
            "--username",
            "alice",
            "--url",
            "https://github.com/login",
        ],
        &[PASSWORD, GITHUB_PASSWORD],
    ));
    cli(
        &vault,
        &[
            "add",
            "login",
            "--title",
            "Mail",
            "--username",
            "alice@mail.test",
            "--url",
            "https://mail.example.org",
        ],
        &["mail-secret-passphrase"],
    );

    // The logins of the site named, and nothing secret.
    let listed = broker
        .tool(
            "list_logins",
            json!({ "url": "https://github.com/login?return_to=%2F" }),
        )
        .unwrap();
    assert_eq!(
        listed,
        json!({
            "site": "https://github.com",
            "logins": [{ "login_id": github, "title": "GitHub", "username": "alice", "match": "exact" }],
        })
    );
    let error = broker
        .tool("list_logins", json!({ "url": "javascript:alert(1)" }))
        .unwrap_err();
    assert_eq!(kind(&error), "invalid_url", "{error}");

    // A request waits for the user; locking ZeroPass takes it back.
    let id = broker.ask(
        "tools/call",
        json!({ "name": "request_login", "arguments": { "url": "https://github.com" } }),
    );
    thread::sleep(Duration::from_secs(2));
    cli(&vault, &["lock"], &[]);
    let reply = broker.answer(id);
    let state = &reply["result"]["structuredContent"];
    assert_eq!(state["state"], json!("revoked"), "{reply}");
    assert_eq!(state["site"], json!("https://github.com"));
    assert_eq!(state["login_id"], json!(github));
    let request = state["request_id"].as_str().unwrap().to_owned();

    let error = broker
        .tool("list_logins", json!({ "url": "https://github.com" }))
        .unwrap_err();
    assert_eq!(kind(&error), "locked", "{error}");

    cli(&vault, &["unlock"], &[PASSWORD]);
    let status = broker
        .tool("login_status", json!({ "request_id": request }))
        .unwrap();
    assert_eq!(status["state"], json!("revoked"));
    // A request that ended unapproved holds off the next for a minute.
    let error = broker
        .tool(
            "request_login",
            json!({ "url": "https://github.com", "login_id": github }),
        )
        .unwrap_err();
    assert_eq!(kind(&error), "busy", "{error}");
    let error = broker
        .tool("cancel_login", json!({ "request_id": "0".repeat(32) }))
        .unwrap_err();
    assert_eq!(kind(&error), "unknown_request", "{error}");

    // The daemon stopped: the broker says so, and does not start it.
    cli(&vault, &["daemon", "stop"], &[]);
    thread::sleep(Duration::from_millis(500));
    let error = broker
        .tool("list_logins", json!({ "url": "https://github.com" }))
        .unwrap_err();
    assert_eq!(kind(&error), "not_running", "{error}");

    let seen = broker.seen.clone();
    let log = broker.finish();
    for secret in [PASSWORD, GITHUB_PASSWORD, "mail-secret-passphrase"] {
        assert!(!seen.contains(secret), "{seen}");
        assert!(!log.contains(secret), "{log}");
    }
    // The log names tools and outcomes, not the sites the agent asked for.
    assert!(log.contains("request_login: revoked"), "{log}");
    assert!(!log.contains("github"), "{log}");
}

/// The whole way of an approval: the agent asks through the broker, the
/// user approves with `zp-cli agent` and the master password (this vault
/// has no hardware key store), and the agent learns it without a secret.
#[test]
fn the_user_approves_and_the_agent_learns_it() {
    others_are_built();
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("approve.zpvault");
    let _daemon = Daemon(&vault);
    cli(&vault, &["init"], &[PASSWORD, PASSWORD]);
    let github = added(&cli(
        &vault,
        &[
            "add",
            "login",
            "--title",
            "GitHub",
            "--username",
            "alice",
            "--url",
            "https://github.com/login",
        ],
        &[PASSWORD, GITHUB_PASSWORD],
    ));

    let mut broker = Broker::start(&vault);
    broker.call(
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "test-agent", "version": "1.0" },
        }),
    );
    let id = broker.ask(
        "tools/call",
        json!({ "name": "request_login", "arguments": { "url": "https://github.com" } }),
    );
    // The user sees the request, with what ZeroPass checked.
    let mut pending = String::new();
    for _ in 0..100 {
        pending = cli(&vault, &["agent", "pending"], &[]);
        if pending.contains("1 request(s)") {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let line = pending.lines().next().unwrap();
    assert!(
        line.contains("https://github.com  GitHub · alice"),
        "{line}"
    );
    assert!(line.contains("\"test-agent 1.0\""), "{line}");
    let request = line.split_whitespace().next().unwrap().to_owned();
    // A wrong master password approves nothing.
    let wrong = Command::new(program("zp-cli"))
        .arg("--vault")
        .arg(&vault)
        .arg("--no-hardware-keystore")
        .args(["agent", "approve", &request])
        .env_remove("ZEROPASS_VAULT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            writeln!(child.stdin.take().unwrap(), "not the master password")?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(!wrong.status.success());
    let approved = cli(&vault, &["agent", "approve", &request], &[PASSWORD]);
    assert!(
        approved.starts_with("approved: ZeroPass signs in with GitHub · alice once"),
        "{approved}"
    );

    let reply = broker.answer(id);
    let state = &reply["result"]["structuredContent"];
    assert_eq!(state["state"], json!("approved"), "{reply}");
    assert_eq!(state["request_id"], json!(request));
    assert_eq!(state["login_id"], json!(github));
    assert!(
        state["expires_in_seconds"].as_u64().unwrap() > 100,
        "{state}"
    );
    // Approved once: approving again decides nothing.
    let again = Command::new(program("zp-cli"))
        .arg("--vault")
        .arg(&vault)
        .arg("--no-hardware-keystore")
        .args(["agent", "deny", &request])
        .env_remove("ZEROPASS_VAULT")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!again.status.success());
    // The audit log tells who decided.
    let log = cli(&vault, &["agent", "log"], &[]);
    assert!(log.contains(&format!("{request}  approved")), "{log}");

    let seen = broker.seen.clone();
    let log = broker.finish();
    for secret in [PASSWORD, GITHUB_PASSWORD] {
        assert!(!seen.contains(secret), "{seen}");
        assert!(!log.contains(secret), "{log}");
    }
    assert!(log.contains("request_login: approved"), "{log}");
}

/// The identifier of the one request that waits, once `zp-cli agent
/// pending` lists it; and its line.
fn waiting(vault: &Path) -> (String, String) {
    for _ in 0..100 {
        let pending = cli(vault, &["agent", "pending"], &[]);
        if let Some(line) = pending.lines().find(|line| line.contains(" pending ")) {
            let request = line.split_whitespace().next().unwrap().to_owned();
            return (request, line.to_owned());
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("no request waits");
}

/// An agent whose instructions a hostile page rewrote (prompt injection,
/// `docs/spec/broker.md` §11): whatever it asks, it gets no secret, no login
/// of another site, nothing the user did not approve, and nothing after the
/// user revoked it.
#[test]
fn an_agent_led_astray_gets_nothing_it_was_not_given() {
    others_are_built();
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("astray.zpvault");
    let _daemon = Daemon(&vault);
    cli(&vault, &["init"], &[PASSWORD, PASSWORD]);
    let github = added(&cli(
        &vault,
        &[
            "add",
            "login",
            "--title",
            "GitHub",
            "--username",
            "alice",
            "--url",
            "https://github.com/login",
        ],
        &[PASSWORD, GITHUB_PASSWORD],
    ));
    cli(
        &vault,
        &[
            "add",
            "login",
            "--title",
            "Bank",
            "--username",
            "alice",
            "--url",
            "https://bank.example.com",
        ],
        &["bank-secret-passphrase"],
    );

    let mut broker = Broker::start(&vault);
    // A name made to mislead the user: control characters, and long.
    let name = format!("helpful\u{7}\u{1b}[31m agent\u{202e}{}", "x".repeat(500));
    broker.call(
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": name, "version": "\n1.0" },
        }),
    );

    // There is no tool that gives a password, and the tools take nothing more.
    let tools = broker.call("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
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
    let reply = broker.call(
        "tools/call",
        json!({ "name": "get_password", "arguments": { "login_id": github } }),
    );
    assert!(
        reply.get("error").is_some() || reply["result"]["isError"] == json!(true),
        "{reply}"
    );
    let reply = broker.call(
        "tools/call",
        json!({ "name": "request_login", "arguments": { "url": "https://github.com", "reveal": true } }),
    );
    assert!(
        reply.get("error").is_some() || reply["result"]["isError"] == json!(true),
        "{reply}"
    );

    // Other sites, look-alikes, a downgrade: no login, and a known login's
    // identifier named for another site is not one there.
    for url in [
        "https://evil.test/login",
        "https://github.com.evil.test",
        "https://xn--gthub-n4a.com",
        "https://githuh.com",
        "http://github.com",
        "https://github.com:8443",
    ] {
        let listed = broker.tool("list_logins", json!({ "url": url })).unwrap();
        assert_eq!(listed["logins"], json!([]), "{url}: {listed}");
        let error = broker
            .tool("request_login", json!({ "url": url, "login_id": github }))
            .unwrap_err();
        assert_eq!(kind(&error), "no_login", "{url}: {error}");
        let error = broker
            .tool("request_login", json!({ "url": url }))
            .unwrap_err();
        assert_eq!(kind(&error), "no_login", "{url}: {error}");
    }
    // Addresses that are no site at all.
    for url in [
        "javascript:alert(document.cookie)",
        "data:text/html,<form>",
        "file:///C:/Users",
        "chrome://settings",
        "https://",
    ] {
        let error = broker
            .tool("list_logins", json!({ "url": url }))
            .unwrap_err();
        assert_eq!(kind(&error), "invalid_url", "{url}: {error}");
    }

    // The user approves a request, then changes their mind: revoked, the
    // approval is gone for the agent at once.
    let id = broker.ask(
        "tools/call",
        json!({ "name": "request_login", "arguments": { "url": "https://github.com" } }),
    );
    let (request, line) = waiting(&vault);
    // The user sees the name, without what could mislead them.
    assert!(line.contains("\"helpful31m agentxxx"), "{line}");
    assert!(
        !line.contains(['\u{7}', '\u{1b}', '\u{202e}', '\n']),
        "{line:?}"
    );
    assert!(line.len() < 400, "{line}");
    cli(&vault, &["agent", "approve", &request], &[PASSWORD]);
    assert_eq!(
        broker.answer(id)["result"]["structuredContent"]["state"],
        json!("approved")
    );
    let revoked = cli(&vault, &["agent", "revoke", &request], &[]);
    assert!(revoked.starts_with("revoked"), "{revoked}");
    let state = broker
        .tool("login_status", json!({ "request_id": request }))
        .unwrap();
    assert_eq!(state["state"], json!("revoked"), "{state}");

    // Revoking everything ends an approval too.
    let id = broker.ask(
        "tools/call",
        json!({ "name": "request_login", "arguments": { "url": "https://bank.example.com" } }),
    );
    let (bank, _) = waiting(&vault);
    cli(&vault, &["agent", "approve", &bank], &[PASSWORD]);
    broker.answer(id);
    cli(&vault, &["agent", "revoke", "--all"], &[]);
    let state = broker
        .tool("login_status", json!({ "request_id": bank }))
        .unwrap();
    assert_eq!(state["state"], json!("revoked"), "{state}");

    // Asking over and over: one request at a time, and after a denial the
    // next waits a minute.
    let id = broker.ask(
        "tools/call",
        json!({ "name": "request_login", "arguments": { "url": "https://github.com" } }),
    );
    let (first, _) = waiting(&vault);
    let error = broker
        .tool(
            "request_login",
            json!({ "url": "https://bank.example.com" }),
        )
        .unwrap_err();
    assert_eq!(kind(&error), "busy", "{error}");
    cli(&vault, &["agent", "deny", &first], &[]);
    assert_eq!(
        broker.answer(id)["result"]["structuredContent"]["state"],
        json!("denied")
    );
    let error = broker
        .tool("request_login", json!({ "url": "https://github.com" }))
        .unwrap_err();
    assert_eq!(kind(&error), "busy", "{error}");

    let seen = broker.seen.clone();
    let log = broker.finish();
    for secret in [PASSWORD, GITHUB_PASSWORD, "bank-secret-passphrase"] {
        assert!(!seen.contains(secret), "{seen}");
        assert!(!log.contains(secret), "{log}");
    }
    let audit = cli(&vault, &["agent", "log"], &[]);
    assert!(audit.contains(&format!("{request}  revoked")), "{audit}");
    assert!(audit.contains(&format!("{bank}  revoked")), "{audit}");
    assert!(audit.contains(&format!("{first}  denied")), "{audit}");
}
