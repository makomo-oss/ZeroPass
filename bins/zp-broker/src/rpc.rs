//! JSON-RPC 2.0 over standard input and output, as MCP's stdio transport
//! carries it: one message per line (`docs/spec/broker.md` §3.1).

use std::io::{self, BufRead, Read, Write};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};

/// The longest message read, in bytes: a longer one ends the conversation.
pub(crate) const MAX_LINE: usize = 1 << 20;

/// The message is not JSON.
pub(crate) const PARSE_ERROR: i64 = -32700;
/// The message is not a JSON-RPC request.
pub(crate) const INVALID_REQUEST: i64 = -32600;
/// The method is not one the server has.
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
/// The parameters are not those of the method.
pub(crate) const INVALID_PARAMS: i64 = -32602;

/// Reads one message: a line, without its line break. `None` at the end of
/// the input; an error if the line is longer than [`MAX_LINE`].
pub(crate) fn read_line(input: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let limit = u64::try_from(MAX_LINE + 1).unwrap_or(u64::MAX);
    if input.take(limit).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    } else if line.len() > MAX_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a message is longer than 1 MiB",
        ));
    }
    Ok(Some(line))
}

/// A message from the client, as far as the server cares.
#[derive(Debug, PartialEq)]
pub(crate) enum Incoming {
    /// A request, to be answered.
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    /// A notification: never answered.
    Notification { method: String, params: Value },
    /// A response: the server asks nothing, so it answers nothing of the
    /// server's.
    Response,
    /// Not a message the server can take: answered with this error.
    Invalid {
        id: Value,
        code: i64,
        message: String,
    },
}

impl Incoming {
    /// Reads one line.
    pub(crate) fn read(line: &[u8]) -> Self {
        let invalid = |id: Value, code: i64, message: &str| Incoming::Invalid {
            id,
            code,
            message: message.to_owned(),
        };
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            return invalid(Value::Null, PARSE_ERROR, "the message is not JSON");
        };
        // A batch (an array) too: MCP no longer has them.
        let Value::Object(mut message) = value else {
            return invalid(Value::Null, INVALID_REQUEST, "a message is one JSON object");
        };
        let id = message.remove("id");
        // MCP: an identifier is a string or a number, never null.
        let id = match id {
            None => None,
            Some(id @ (Value::String(_) | Value::Number(_))) => Some(id),
            Some(_) => {
                return invalid(
                    Value::Null,
                    INVALID_REQUEST,
                    "an id is a string or a number",
                );
            }
        };
        if message.get("jsonrpc") != Some(&json!("2.0")) {
            return invalid(
                id.unwrap_or(Value::Null),
                INVALID_REQUEST,
                "the message is not JSON-RPC 2.0",
            );
        }
        let params = message.remove("params").unwrap_or(Value::Null);
        match (message.remove("method"), id) {
            (Some(Value::String(method)), Some(id)) => Incoming::Request { id, method, params },
            (Some(Value::String(method)), None) => Incoming::Notification { method, params },
            (Some(_), id) => invalid(
                id.unwrap_or(Value::Null),
                INVALID_REQUEST,
                "the method is a string",
            ),
            (None, Some(_)) if message.contains_key("result") || message.contains_key("error") => {
                Incoming::Response
            }
            (None, id) => invalid(
                id.unwrap_or(Value::Null),
                INVALID_REQUEST,
                "the message has no method",
            ),
        }
    }
}

/// The answer to request `id`.
pub(crate) fn result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// The error that answers request `id`.
pub(crate) fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Where the server's messages go, one line each and each whole, whichever
/// thread sends it.
#[derive(Clone)]
pub(crate) struct Output(Arc<Mutex<Box<dyn Write + Send>>>);

impl Output {
    pub(crate) fn new(writer: impl Write + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(writer))))
    }

    /// Sends one message. JSON has no line break of its own: one in a string
    /// is written `\n`.
    pub(crate) fn send(&self, message: &Value) -> io::Result<()> {
        let mut line = serde_json::to_vec(message).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut writer = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        writer.write_all(&line)?;
        writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Incoming {
        Incoming::read(text.as_bytes())
    }

    #[test]
    fn messages_are_told_apart() {
        assert_eq!(
            read(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
            Incoming::Request {
                id: json!(1),
                method: "ping".into(),
                params: Value::Null
            }
        );
        assert_eq!(
            read(r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#),
            Incoming::Notification {
                method: "notifications/initialized".into(),
                params: json!({})
            }
        );
        assert_eq!(
            read(r#"{"jsonrpc":"2.0","id":"a","result":{}}"#),
            Incoming::Response
        );
    }

    #[test]
    fn what_is_not_a_request_is_answered_with_an_error() {
        let code = |text: &str| match read(text) {
            Incoming::Invalid { id, code, .. } => (id, code),
            other => panic!("{other:?}"),
        };
        assert_eq!(code("{"), (Value::Null, PARSE_ERROR));
        assert_eq!(
            code(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#),
            (Value::Null, INVALID_REQUEST)
        );
        assert_eq!(
            code(r#"{"jsonrpc":"1.0","id":7,"method":"ping"}"#),
            (json!(7), INVALID_REQUEST)
        );
        assert_eq!(
            code(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#),
            (Value::Null, INVALID_REQUEST)
        );
        assert_eq!(
            code(r#"{"jsonrpc":"2.0","id":"x","method":5}"#),
            (json!("x"), INVALID_REQUEST)
        );
        assert_eq!(
            code(r#"{"jsonrpc":"2.0","id":"x"}"#),
            (json!("x"), INVALID_REQUEST)
        );
    }

    #[test]
    fn lines_are_read_up_to_the_limit() {
        let mut input = io::Cursor::new(b"one\r\ntwo\n\nlast".to_vec());
        assert_eq!(read_line(&mut input).unwrap().unwrap(), b"one");
        assert_eq!(read_line(&mut input).unwrap().unwrap(), b"two");
        assert_eq!(read_line(&mut input).unwrap().unwrap(), b"");
        assert_eq!(read_line(&mut input).unwrap().unwrap(), b"last");
        assert!(read_line(&mut input).unwrap().is_none());

        let mut longest = vec![b'x'; MAX_LINE];
        longest.push(b'\n');
        let mut input = io::Cursor::new(longest);
        assert_eq!(read_line(&mut input).unwrap().unwrap().len(), MAX_LINE);
        let mut input = io::Cursor::new(vec![b'x'; MAX_LINE + 1]);
        assert!(read_line(&mut input).is_err());
    }

    #[test]
    fn a_message_is_one_line() {
        let written = Arc::new(Mutex::new(Vec::new()));
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let output = Output::new(Shared(Arc::clone(&written)));
        output
            .send(&result(&json!(1), json!({ "text": "two\nlines" })))
            .unwrap();
        let written = written.lock().unwrap().clone();
        let text = String::from_utf8(written).unwrap();
        assert_eq!(text.matches('\n').count(), 1, "{text}");
        assert!(text.ends_with('\n'), "{text}");
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({ "jsonrpc": "2.0", "id": 1, "result": { "text": "two\nlines" } })
        );
    }
}
