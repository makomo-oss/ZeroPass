//! The MCP session, fed lines as a client writes them.

use std::io::{Cursor, Write};
use std::time::{Duration, Instant};

use zp_ipc::proto::{self, AgentState, request};

use super::*;
use crate::fake::{Fake, Started, state};
use crate::rpc::{INVALID_REQUEST, PARSE_ERROR};

/// What the server wrote, shared with the test.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl Write for Written {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Written {
    fn messages(&self) -> Vec<Value> {
        let bytes = self.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Waits for the answers of tool calls, which come from their threads.
    fn wait_for(&self, count: usize) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let messages = self.messages();
            if messages.len() >= count || Instant::now() > deadline {
                return messages;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn server(fake: Fake, timing: Timing) -> (Server<Fake>, Written) {
    let written = Written::default();
    (
        Server::new(
            fake,
            Output::new(written.clone()),
            timing,
            Arc::new(Started::default()),
        ),
        written,
    )
}

fn feed(server: &mut Server<Fake>, messages: &[Value]) {
    let mut text = String::new();
    for message in messages {
        text.push_str(&message.to_string());
        text.push('\n');
    }
    server.run(&mut Cursor::new(text.into_bytes())).unwrap();
}

fn request(id: u64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn notification(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "method": method, "params": params })
}

fn initialize(id: u64, version: &str) -> Value {
    request(
        id,
        "initialize",
        json!({
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": { "name": "claude-code", "version": "2.1.0" },
        }),
    )
}

fn tool(id: u64, name: &str, arguments: Value) -> Value {
    request(
        id,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
}

fn quick() -> Timing {
    Timing {
        wait: Duration::from_secs(30),
        poll: Duration::from_millis(5),
    }
}

fn never_asked() -> Fake {
    Fake::new(|body| panic!("asked the daemon {body:?}"))
}

#[test]
fn initialize_agrees_on_a_version() {
    let (mut server, written) = server(never_asked(), quick());
    feed(
        &mut server,
        &[
            initialize(1, "2025-06-18"),
            notification("notifications/initialized", json!({})),
            initialize(2, "2024-11-05"),
            initialize(3, "2099-01-01"),
        ],
    );
    let messages = written.messages();
    assert_eq!(messages.len(), 3, "{messages:?}");
    let versions: Vec<&Value> = messages
        .iter()
        .map(|message| &message["result"]["protocolVersion"])
        .collect();
    assert_eq!(
        versions,
        [
            &json!("2025-06-18"),
            &json!("2024-11-05"),
            &json!("2025-11-25")
        ]
    );
    let result = &messages[0]["result"];
    assert_eq!(
        result["capabilities"],
        json!({ "tools": { "listChanged": false } })
    );
    assert_eq!(result["serverInfo"]["name"], json!("zeropass"));
    assert_eq!(result["serverInfo"]["title"], json!("ZeroPass"));
    let instructions = result["instructions"].as_str().unwrap();
    for words in [
        "list_logins",
        "request_login",
        "one-time codes",
        "Never ask the user for a password",
    ] {
        assert!(instructions.contains(words), "{instructions}");
    }
    assert_eq!(messages[0]["id"], json!(1));
}

#[test]
fn the_session_answers_what_it_knows_and_refuses_the_rest() {
    let (mut server, written) = server(never_asked(), quick());
    feed(&mut server, &[request(1, "ping", Value::Null)]);
    server
        .run(&mut Cursor::new(
            b"{not json\n\n[]\n{\"jsonrpc\":\"2.0\",\"id\":\"r\",\"result\":{}}\n".to_vec(),
        ))
        .unwrap();
    feed(
        &mut server,
        &[
            request(2, "resources/list", json!({})),
            request(3, "sampling/createMessage", json!({})),
            notification("notifications/whatever", json!({})),
            request(4, "tools/list", json!({})),
        ],
    );
    let messages = written.messages();
    assert_eq!(messages.len(), 6, "{messages:?}");
    assert_eq!(
        messages[0],
        json!({ "jsonrpc": "2.0", "id": 1, "result": {} })
    );
    assert_eq!(messages[1]["error"]["code"], json!(PARSE_ERROR));
    assert_eq!(messages[1]["id"], Value::Null);
    assert_eq!(messages[2]["error"]["code"], json!(INVALID_REQUEST));
    assert_eq!(messages[3]["error"]["code"], json!(METHOD_NOT_FOUND));
    assert_eq!(messages[4]["error"]["code"], json!(METHOD_NOT_FOUND));
    let tools = messages[5]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
}

#[test]
fn wrong_tool_arguments_are_invalid_params() {
    let (mut server, written) = server(never_asked(), quick());
    feed(
        &mut server,
        &[
            tool(1, "get_password", json!({ "url": "https://github.com" })),
            tool(2, "list_logins", json!({})),
            tool(3, "login_status", json!({ "request_id": 5 })),
        ],
    );
    let messages = written.messages();
    assert_eq!(messages.len(), 3);
    for message in messages {
        assert_eq!(message["error"]["code"], json!(INVALID_PARAMS), "{message}");
    }
}

#[test]
fn a_tool_call_is_answered_with_its_result() {
    let fake = Fake::new(|body| match body {
        request::Body::AgentLogins(_) => Ok(proto::response::Body::AgentLoginList(
            proto::AgentLoginList {
                origin: "https://github.com".into(),
                logins: Vec::new(),
            },
        )),
        other => panic!("{other:?}"),
    });
    let (mut server, written) = server(fake, quick());
    feed(
        &mut server,
        &[tool(
            7,
            "list_logins",
            json!({ "url": "https://github.com" }),
        )],
    );
    let messages = written.wait_for(1);
    assert_eq!(messages[0]["id"], json!(7));
    let result = &messages[0]["result"];
    assert_eq!(result["isError"], json!(false));
    assert_eq!(
        result["structuredContent"],
        json!({ "site": "https://github.com", "logins": [] })
    );
}

#[test]
fn the_agent_is_named_as_its_client_names_itself() {
    let fake = Fake::new(|_| Ok(state(AgentState::Denied, 0)));
    let asked = fake.asked();
    let (mut server, written) = server(fake, quick());
    feed(
        &mut server,
        &[
            initialize(1, "2025-11-25"),
            tool(2, "request_login", json!({ "url": "https://github.com" })),
        ],
    );
    let messages = written.wait_for(2);
    assert_eq!(
        messages[1]["result"]["structuredContent"]["state"],
        json!("denied")
    );
    let asked = asked.lock().unwrap();
    match &asked[0] {
        request::Body::AgentRequestLogin(request) => assert_eq!(request.agent, "claude-code 2.1.0"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn calls_wait_side_by_side_and_a_cancelled_one_is_not_answered() {
    // The user never answers.
    let fake = Fake::new(|_| Ok(state(AgentState::Pending, 100_000)));
    let (mut server, written) = server(fake, quick());
    let id = "ab".repeat(16);
    feed(
        &mut server,
        &[
            tool(1, "login_status", json!({ "request_id": id })),
            tool(2, "login_status", json!({ "request_id": id })),
            request(3, "ping", json!({})),
            notification(
                "notifications/cancelled",
                json!({ "requestId": 1, "reason": "user" }),
            ),
            // Already over, or never made: nothing happens.
            notification("notifications/cancelled", json!({ "requestId": 99 })),
        ],
    );
    // The ping is answered while both calls wait.
    let messages = written.wait_for(1);
    assert_eq!(messages[0]["id"], json!(3));
    // The cancelled call ends without an answer; the other still waits.
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.calls.lock().unwrap().len() > 1 {
        assert!(Instant::now() < deadline, "the cancelled call did not end");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(server.calls.lock().unwrap().contains_key("2"));
    feed(
        &mut server,
        &[notification(
            "notifications/cancelled",
            json!({ "requestId": 2 }),
        )],
    );
    while !server.calls.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the cancelled call did not end");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(written.messages().len(), 1);
}

#[test]
fn too_many_calls_at_once_are_turned_away() {
    let fake = Fake::new(|_| Ok(state(AgentState::Pending, 100_000)));
    let (mut server, written) = server(fake, quick());
    let id = "ab".repeat(16);
    let calls: Vec<Value> = (1..=MAX_CALLS as u64 + 1)
        .map(|n| tool(n, "login_status", json!({ "request_id": id })))
        .collect();
    feed(&mut server, &calls);
    let messages = written.wait_for(1);
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["id"], json!(MAX_CALLS + 1));
    assert_eq!(messages[0]["result"]["isError"], json!(true));
    let text = messages[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(text.starts_with("busy: "), "{text}");
    let cancels: Vec<Value> = (1..=MAX_CALLS as u64)
        .map(|n| notification("notifications/cancelled", json!({ "requestId": n })))
        .collect();
    feed(&mut server, &cancels);
}

#[test]
fn a_message_over_the_limit_ends_the_session() {
    let (mut server, _written) = server(never_asked(), quick());
    let mut long = vec![b' '; rpc::MAX_LINE + 1];
    long.push(b'\n');
    assert!(server.run(&mut Cursor::new(long)).is_err());
}
