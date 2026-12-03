//! A stand-in for the vault daemon in the tests: it answers as a test says,
//! and keeps what it was asked.

use std::sync::{Arc, Mutex};

use zp_ipc::proto::{self, AgentState, request, response};

use crate::daemon::{Daemon, Failure};

type Answer = dyn Fn(&request::Body) -> Result<response::Body, Failure> + Send + Sync;

pub(crate) struct Fake {
    answer: Box<Answer>,
    asked: Arc<Mutex<Vec<request::Body>>>,
}

impl Fake {
    pub(crate) fn new(
        answer: impl Fn(&request::Body) -> Result<response::Body, Failure> + Send + Sync + 'static,
    ) -> Self {
        Self {
            answer: Box::new(answer),
            asked: Arc::default(),
        }
    }

    /// What it was asked, as it goes on.
    pub(crate) fn asked(&self) -> Arc<Mutex<Vec<request::Body>>> {
        Arc::clone(&self.asked)
    }
}

impl Daemon for Fake {
    fn call(&self, body: request::Body) -> Result<response::Body, Failure> {
        self.asked.lock().unwrap().push(body.clone());
        (self.answer)(&body)
    }
}

/// A request of the agent for GitHub, as the daemon tells it.
pub(crate) fn state(state: AgentState, remaining_ms: u64) -> response::Body {
    response::Body::AgentRequestState(proto::AgentRequestState {
        request_id: vec![0xab; 16],
        state: state as i32,
        origin: "https://github.com".into(),
        item_id: vec![0xcd; 16],
        title: "GitHub".into(),
        username: "alice".into(),
        agent: "claude-code 2.1.0".into(),
        requested_ms: 1_800_000_000_000,
        remaining_ms,
        ..proto::AgentRequestState::default()
    })
}

/// The daemon's error with `code`.
pub(crate) fn remote(code: proto::ErrorCode) -> Failure {
    Failure::Remote(proto::Error::new(code, "what the daemon says"))
}

/// A stand-in for the desktop application: counts how often it was started.
#[derive(Default)]
pub(crate) struct Started(pub(crate) std::sync::atomic::AtomicUsize);

impl Started {
    pub(crate) fn count(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl crate::app::App for Started {
    fn start(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}
