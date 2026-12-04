//! The item data model.
//!
//! Items are serialised with Protocol Buffers and stored only inside an AEAD
//! envelope (`docs/spec/crypto.md` §9): the item kind and every field, including
//! titles and URLs, are ciphertext on disk. The message types in this module are
//! the source of truth for the wire format; field tags must never be reused.
//!
//! Each kind belongs to exactly one key domain:
//!
//! | Kind | Domain |
//! |---|---|
//! | [`Login`], [`SecureNote`] | [`Password`] |
//! | [`TotpEntry`] | [`Totp`] |
//! | [`PasskeyCredential`] | [`Passkey`] |
//! | [`AgentRequest`], [`AgentDecision`] | [`Password`] |
//!
//! The last two are not the user's items but records: the audit log of the
//! sign-in requests of AI agents (`docs/spec/broker.md` §8, ADR-0014). They
//! never appear where items are listed, searched or exported
//! ([`Content::is_record`]).
//!
//! All item types wipe their contents on drop and print nothing in `Debug`.

use core::fmt;

use prost::Message;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zp_crypto::{Domain, DomainId, ItemId, Passkey, Password, Totp};

use crate::VaultError;

mod sealed {
    pub trait Sealed {}
}

/// The kind of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemKind {
    /// A website or application login.
    Login,
    /// A free-form secure note.
    SecureNote,
    /// A TOTP (two-factor) seed.
    Totp,
    /// A WebAuthn passkey credential.
    Passkey,
    /// The record of a sign-in request of an AI agent.
    AgentRequest,
    /// The record of a decision on such a request, made on another device.
    AgentDecision,
}

impl ItemKind {
    /// The key domain items of this kind are stored in.
    pub const fn domain(self) -> DomainId {
        match self {
            ItemKind::Login
            | ItemKind::SecureNote
            | ItemKind::AgentRequest
            | ItemKind::AgentDecision => DomainId::Password,
            ItemKind::Totp => DomainId::Totp,
            ItemKind::Passkey => DomainId::Passkey,
        }
    }
}

/// A website or application login.
#[derive(Clone, PartialEq, Message, Zeroize, ZeroizeOnDrop)]
#[prost(skip_debug)]
pub struct Login {
    /// Display name.
    #[prost(string, tag = "1")]
    pub title: String,
    /// User name or e-mail address.
    #[prost(string, tag = "2")]
    pub username: String,
    /// The password.
    #[prost(string, tag = "3")]
    pub password: String,
    /// URLs this login applies to.
    #[prost(string, repeated, tag = "4")]
    pub urls: Vec<String>,
    /// Free-form notes.
    #[prost(string, tag = "5")]
    pub notes: String,
}

impl Login {
    /// Creates a login with the given title, user name and password.
    pub fn new(
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            username: username.into(),
            password: password.into(),
            urls: Vec::new(),
            notes: String::new(),
        }
    }

    /// Adds a URL this login applies to.
    #[must_use]
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.urls.push(url.into());
        self
    }
}

/// A free-form secure note.
#[derive(Clone, PartialEq, Message, Zeroize, ZeroizeOnDrop)]
#[prost(skip_debug)]
pub struct SecureNote {
    /// Display name.
    #[prost(string, tag = "1")]
    pub title: String,
    /// The note text.
    #[prost(string, tag = "2")]
    pub body: String,
}

impl SecureNote {
    /// Creates a note.
    pub fn new(title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
        }
    }
}

/// Hash function of a TOTP entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum TotpAlgorithm {
    /// HMAC-SHA-1 (the default of virtually every service).
    Sha1 = 0,
    /// HMAC-SHA-256.
    Sha256 = 1,
    /// HMAC-SHA-512.
    Sha512 = 2,
}

/// A TOTP seed and its parameters (RFC 6238).
#[derive(Clone, PartialEq, Message, Zeroize, ZeroizeOnDrop)]
#[prost(skip_debug)]
pub struct TotpEntry {
    /// The service that issued the secret.
    #[prost(string, tag = "1")]
    pub issuer: String,
    /// The account the secret belongs to.
    #[prost(string, tag = "2")]
    pub account: String,
    /// The shared secret (raw bytes, not Base32).
    #[prost(bytes = "vec", tag = "3")]
    pub secret: Vec<u8>,
    /// Hash function; see [`TotpAlgorithm`].
    #[prost(enumeration = "TotpAlgorithm", tag = "4")]
    pub algorithm: i32,
    /// Number of digits in a code (6 to 8).
    #[prost(uint32, tag = "5")]
    pub digits: u32,
    /// Time step in seconds.
    #[prost(uint32, tag = "6")]
    pub period: u32,
    /// The [`Login`] this entry belongs to (16 bytes), or empty.
    #[prost(bytes = "vec", tag = "7")]
    pub login_item_id: Vec<u8>,
}

impl TotpEntry {
    /// Default number of digits.
    pub const DEFAULT_DIGITS: u32 = 6;
    /// Default time step in seconds.
    pub const DEFAULT_PERIOD: u32 = 30;

    /// Creates an entry with the common parameters: SHA-1, 6 digits, 30 seconds.
    pub fn new(issuer: impl Into<String>, account: impl Into<String>, secret: Vec<u8>) -> Self {
        Self {
            issuer: issuer.into(),
            account: account.into(),
            secret,
            algorithm: TotpAlgorithm::Sha1 as i32,
            digits: Self::DEFAULT_DIGITS,
            period: Self::DEFAULT_PERIOD,
            login_item_id: Vec::new(),
        }
    }

    /// Links this entry to a login.
    #[must_use]
    pub fn for_login(mut self, login: ItemId) -> Self {
        self.login_item_id = login.as_bytes().to_vec();
        self
    }

    /// The linked login, if any.
    pub fn login(&self) -> Option<ItemId> {
        ItemId::from_slice(&self.login_item_id)
    }
}

/// A WebAuthn passkey credential. The signing engine arrives with Phase 5; the
/// stored shape is fixed here so the passkey domain is exercised from the start.
#[derive(Clone, PartialEq, Message, Zeroize, ZeroizeOnDrop)]
#[prost(skip_debug)]
pub struct PasskeyCredential {
    /// Relying party identifier (for example `example.com`).
    #[prost(string, tag = "1")]
    pub rp_id: String,
    /// Relying party display name.
    #[prost(string, tag = "2")]
    pub rp_name: String,
    /// The user handle assigned by the relying party.
    #[prost(bytes = "vec", tag = "3")]
    pub user_handle: Vec<u8>,
    /// The user's account name.
    #[prost(string, tag = "4")]
    pub user_name: String,
    /// The user's display name.
    #[prost(string, tag = "5")]
    pub user_display_name: String,
    /// The credential identifier.
    #[prost(bytes = "vec", tag = "6")]
    pub credential_id: Vec<u8>,
    /// The private key, PKCS #8 DER.
    #[prost(bytes = "vec", tag = "7")]
    pub private_key: Vec<u8>,
    /// COSE algorithm identifier (`-7` = ES256, `-8` = EdDSA).
    #[prost(sint32, tag = "8")]
    pub cose_algorithm: i32,
}

/// Where a sign-in request of an AI agent stands (`docs/spec/broker.md` §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum AgentState {
    /// Not set.
    Unspecified = 0,
    /// Waiting for the user.
    Pending = 1,
    /// Approved; ZeroPass has not started to sign in yet.
    Approved = 2,
    /// The password was filled into the page, for the agent to send (the
    /// delegated filling of version 0.1, no longer made).
    Used = 3,
    /// The user denied it.
    Denied = 4,
    /// Nobody answered in time, or the approval was not used in time.
    Expired = 5,
    /// The agent took it back.
    Cancelled = 6,
    /// The user took it back, or locked the vault.
    Revoked = 7,
    /// ZeroPass is signing in, in the agent's browser (`docs/spec/broker.md` §7).
    SigningIn = 8,
    /// ZeroPass signed in.
    SignedIn = 9,
    /// ZeroPass could not sign in; `AgentRequest::failure` says why (§7.4).
    Failed = 10,
}

impl AgentState {
    /// Whether nothing more can become of the request.
    pub const fn is_final(self) -> bool {
        !matches!(
            self,
            AgentState::Pending
                | AgentState::Approved
                | AgentState::SigningIn
                | AgentState::Unspecified
        )
    }

    /// The word for it in messages and in what the agent is told.
    pub const fn name(self) -> &'static str {
        match self {
            AgentState::Unspecified => "unspecified",
            AgentState::Pending => "pending",
            AgentState::Approved => "approved",
            AgentState::Used => "used",
            AgentState::Denied => "denied",
            AgentState::Expired => "expired",
            AgentState::Cancelled => "cancelled",
            AgentState::Revoked => "revoked",
            AgentState::SigningIn => "signing_in",
            AgentState::SignedIn => "signed_in",
            AgentState::Failed => "failed",
        }
    }
}

/// The record of a sign-in request of an AI agent, in the audit log
/// (`docs/spec/broker.md` §8.1). Only the daemon of the device that received
/// the request writes it. It holds no secret, and it grants nothing: the
/// grant itself lives in that daemon's memory only (ADR-0014).
#[derive(Clone, PartialEq, Message, Zeroize, ZeroizeOnDrop)]
#[prost(skip_debug)]
pub struct AgentRequest {
    /// The name the agent's MCP client gives itself (not checked).
    #[prost(string, tag = "1")]
    pub agent: String,
    /// The origin the agent asked to sign in to.
    #[prost(string, tag = "2")]
    pub origin: String,
    /// The [`Login`] asked for (16 bytes).
    #[prost(bytes = "vec", tag = "3")]
    pub login_item_id: Vec<u8>,
    /// The login's title when it was asked for.
    #[prost(string, tag = "4")]
    pub login_title: String,
    /// The login's user name when it was asked for.
    #[prost(string, tag = "5")]
    pub login_username: String,
    /// When it was asked for, in milliseconds since the Unix epoch.
    #[prost(uint64, tag = "6")]
    pub requested_ms: u64,
    /// See [`AgentState`].
    #[prost(enumeration = "AgentState", tag = "7")]
    pub state: i32,
    /// When it was approved or denied, or 0.
    #[prost(uint64, tag = "8")]
    pub decided_ms: u64,
    /// The device that approved or denied it (16 bytes), or empty.
    #[prost(bytes = "vec", tag = "9")]
    pub decided_by: Vec<u8>,
    /// When it ended, or 0.
    #[prost(uint64, tag = "10")]
    pub ended_ms: u64,
    /// The device whose daemon received it (16 bytes).
    #[prost(bytes = "vec", tag = "11")]
    pub device_id: Vec<u8>,
    /// When ZeroPass started to sign in, or 0.
    #[prost(uint64, tag = "12")]
    pub started_ms: u64,
    /// Why ZeroPass could not sign in (`docs/spec/broker.md` §7.4), if it
    /// could not.
    #[prost(string, tag = "13")]
    pub failure: String,
}

/// What another device decided about a sign-in request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum AgentVerdict {
    /// Not set.
    Unspecified = 0,
    /// Approve the waiting request.
    Approve = 1,
    /// Deny the waiting request.
    Deny = 2,
    /// End the request, waiting or approved.
    Revoke = 3,
}

/// The record of a decision on a sign-in request, made on a device other
/// than the one that received it (`docs/spec/broker.md` §8.2). That device
/// follows it if the request still waits there.
#[derive(Clone, PartialEq, Message, Zeroize, ZeroizeOnDrop)]
#[prost(skip_debug)]
pub struct AgentDecision {
    /// The [`AgentRequest`] decided on (16 bytes).
    #[prost(bytes = "vec", tag = "1")]
    pub request_item_id: Vec<u8>,
    /// See [`AgentVerdict`].
    #[prost(enumeration = "AgentVerdict", tag = "2")]
    pub verdict: i32,
    /// When it was decided, in milliseconds since the Unix epoch.
    #[prost(uint64, tag = "3")]
    pub decided_ms: u64,
    /// The device that decided (16 bytes).
    #[prost(bytes = "vec", tag = "4")]
    pub device_id: Vec<u8>,
}

/// The content of an item: exactly one of the item kinds.
#[derive(Clone, PartialEq, prost::Oneof)]
#[prost(skip_debug)]
pub enum Content {
    /// A login.
    #[prost(message, tag = "1")]
    Login(Login),
    /// A secure note.
    #[prost(message, tag = "2")]
    SecureNote(SecureNote),
    /// A TOTP entry.
    #[prost(message, tag = "3")]
    Totp(TotpEntry),
    /// A passkey credential.
    #[prost(message, tag = "4")]
    Passkey(PasskeyCredential),
    /// The record of a sign-in request of an AI agent.
    #[prost(message, tag = "5")]
    AgentRequest(AgentRequest),
    /// The record of a decision on such a request.
    #[prost(message, tag = "6")]
    AgentDecision(AgentDecision),
}

impl Content {
    /// The kind of this content.
    pub const fn kind(&self) -> ItemKind {
        match self {
            Content::Login(_) => ItemKind::Login,
            Content::SecureNote(_) => ItemKind::SecureNote,
            Content::Totp(_) => ItemKind::Totp,
            Content::Passkey(_) => ItemKind::Passkey,
            Content::AgentRequest(_) => ItemKind::AgentRequest,
            Content::AgentDecision(_) => ItemKind::AgentDecision,
        }
    }

    /// Whether this is a record of the audit log rather than an item of the
    /// user's: such content is never listed, searched or exported with the
    /// items.
    pub const fn is_record(&self) -> bool {
        matches!(self, Content::AgentRequest(_) | Content::AgentDecision(_))
    }

    /// A human-readable name for lists.
    pub fn title(&self) -> &str {
        match self {
            Content::Login(login) => &login.title,
            Content::SecureNote(note) => &note.title,
            Content::Totp(totp) => &totp.issuer,
            Content::Passkey(passkey) => &passkey.rp_id,
            Content::AgentRequest(request) => &request.origin,
            Content::AgentDecision(_) => "",
        }
    }

    /// Whether the item matches a search query: a case-insensitive substring
    /// match against its non-secret, human-facing fields (titles, user names,
    /// URLs, issuers). Passwords, note bodies and seeds are never searched. An
    /// empty query matches every item. Records ([`Self::is_record`]) match
    /// no query.
    pub fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        let hit = |field: &str| field.to_lowercase().contains(&query);
        match self {
            Content::Login(login) => {
                hit(&login.title) || hit(&login.username) || login.urls.iter().any(|url| hit(url))
            }
            Content::SecureNote(note) => hit(&note.title),
            Content::Totp(totp) => hit(&totp.issuer) || hit(&totp.account),
            Content::Passkey(passkey) => {
                hit(&passkey.rp_id) || hit(&passkey.rp_name) || hit(&passkey.user_name)
            }
            Content::AgentRequest(_) | Content::AgentDecision(_) => false,
        }
    }

    /// Serialises the content for encryption.
    pub fn to_plaintext(&self) -> Zeroizing<Vec<u8>> {
        let record = ItemRecord {
            content: Some(self.clone()),
        };
        Zeroizing::new(record.encode_to_vec())
    }

    /// Parses decrypted content and checks that its kind belongs to `domain`, the
    /// domain of the row it was stored in.
    pub fn from_plaintext(plaintext: &[u8], domain: DomainId) -> Result<Self, VaultError> {
        let mut record = ItemRecord::decode(plaintext).map_err(|_| VaultError::MalformedItem)?;
        let content = record.content.take().ok_or(VaultError::MalformedItem)?;
        if content.kind().domain() != domain {
            return Err(VaultError::MalformedItem);
        }
        Ok(content)
    }
}

/// The top-level message stored inside an item envelope.
#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
struct ItemRecord {
    #[prost(oneof = "Content", tags = "1, 2, 3, 4, 5, 6")]
    content: Option<Content>,
}

/// An item kind, tied at compile time to the key domain it is stored in.
pub trait Item: sealed::Sealed + Sized {
    /// The key domain of this kind.
    type Domain: Domain;
    /// The runtime kind.
    const KIND: ItemKind;

    /// Wraps the item as [`Content`].
    fn into_content(self) -> Content;
    /// Extracts the item if `content` is of this kind.
    fn from_content(content: Content) -> Option<Self>;
}

macro_rules! item {
    ($ty:ident, $variant:ident, $domain:ty) => {
        impl sealed::Sealed for $ty {}

        impl Item for $ty {
            type Domain = $domain;
            const KIND: ItemKind = ItemKind::$variant;

            fn into_content(self) -> Content {
                Content::$variant(self)
            }

            fn from_content(content: Content) -> Option<Self> {
                match content {
                    Content::$variant(item) => Some(item),
                    _ => None,
                }
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), "(<redacted>)"))
            }
        }
    };
}

item!(Login, Login, Password);
item!(SecureNote, SecureNote, Password);
item!(TotpEntry, Totp, Totp);
item!(PasskeyCredential, Passkey, Passkey);
item!(AgentRequest, AgentRequest, Password);
item!(AgentDecision, AgentDecision, Password);

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Content::{:?}(<redacted>)", self.kind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login() -> Login {
        let mut login = Login::new("Example", "alice@example.com", "hunter2-hunter2")
            .with_url("https://example.com/login");
        login.notes = "security question: none".into();
        login
    }

    fn passkey() -> PasskeyCredential {
        PasskeyCredential {
            rp_id: "example.com".into(),
            rp_name: String::new(),
            user_handle: vec![1, 2, 3],
            user_name: String::new(),
            user_display_name: String::new(),
            credential_id: vec![9; 16],
            private_key: vec![7; 48],
            cose_algorithm: -7,
        }
    }

    #[test]
    fn every_kind_round_trips() {
        let totp =
            TotpEntry::new("Example", "alice", vec![1; 20]).for_login(ItemId::from_bytes([5; 16]));
        let contents = [
            login().into_content(),
            SecureNote::new("Wi-Fi", "passphrase: correct horse").into_content(),
            totp.into_content(),
            passkey().into_content(),
            agent_request().into_content(),
            agent_decision().into_content(),
        ];
        for content in contents {
            let bytes = content.to_plaintext();
            let back = Content::from_plaintext(&bytes, content.kind().domain()).unwrap();
            assert_eq!(back, content);
        }
    }

    #[test]
    fn typed_extraction_matches_the_kind() {
        let content = login().into_content();
        assert_eq!(content.kind(), ItemKind::Login);
        assert_eq!(content.title(), "Example");
        assert!(SecureNote::from_content(content.clone()).is_none());
        assert_eq!(Login::from_content(content).unwrap(), login());
    }

    #[test]
    fn kinds_map_to_their_domains() {
        assert_eq!(ItemKind::Login.domain(), DomainId::Password);
        assert_eq!(ItemKind::SecureNote.domain(), DomainId::Password);
        assert_eq!(ItemKind::Totp.domain(), DomainId::Totp);
        assert_eq!(ItemKind::Passkey.domain(), DomainId::Passkey);
        assert_eq!(
            <TotpEntry as Item>::Domain::ID,
            <TotpEntry as Item>::KIND.domain()
        );
        assert_eq!(<Login as Item>::Domain::ID, <Login as Item>::KIND.domain());
        assert_eq!(
            <PasskeyCredential as Item>::Domain::ID,
            <PasskeyCredential as Item>::KIND.domain()
        );
    }

    #[test]
    fn content_stored_in_the_wrong_domain_is_rejected() {
        let bytes = TotpEntry::new("Example", "alice", vec![1; 20])
            .into_content()
            .to_plaintext();
        assert!(matches!(
            Content::from_plaintext(&bytes, DomainId::Password),
            Err(VaultError::MalformedItem)
        ));
        assert!(Content::from_plaintext(&bytes, DomainId::Totp).is_ok());
    }

    #[test]
    fn garbage_and_empty_records_are_rejected() {
        for bytes in [&[][..], &[0xFF, 0xFF, 0xFF], &[0x0A, 0x05, 0x01]] {
            assert!(matches!(
                Content::from_plaintext(bytes, DomainId::Password),
                Err(VaultError::MalformedItem)
            ));
        }
    }

    #[test]
    fn wire_format_is_stable() {
        // Field tags are part of the on-disk format: ItemRecord.login = 1,
        // Login.title = 1, Login.username = 2, Login.password = 3.
        let bytes = Login::new("t", "u", "p").into_content().to_plaintext();
        assert_eq!(
            bytes.as_slice(),
            [
                0x0A, 0x09, 0x0A, 0x01, b't', 0x12, 0x01, b'u', 0x1A, 0x01, b'p'
            ]
        );
    }

    #[test]
    fn totp_defaults_and_login_link() {
        let entry = TotpEntry::new("Example", "alice", vec![1; 20]);
        assert_eq!(entry.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!((entry.digits, entry.period), (6, 30));
        assert_eq!(entry.login(), None);
        let linked = entry.for_login(ItemId::from_bytes([5; 16]));
        assert_eq!(linked.login(), Some(ItemId::from_bytes([5; 16])));
    }

    #[test]
    fn debug_output_reveals_nothing() {
        assert_eq!(format!("{:?}", login()), "Login(<redacted>)");
        assert_eq!(
            format!("{:?}", login().into_content()),
            "Content::Login(<redacted>)"
        );
    }

    fn agent_request() -> AgentRequest {
        AgentRequest {
            agent: "claude-code 2.1.0".into(),
            origin: "https://example.com".into(),
            login_item_id: vec![5; 16],
            login_title: "Example".into(),
            login_username: "alice".into(),
            requested_ms: 1_700_000_000_000,
            state: AgentState::Approved as i32,
            decided_ms: 1_700_000_010_000,
            decided_by: vec![6; 16],
            ended_ms: 0,
            device_id: vec![6; 16],
            started_ms: 0,
            failure: String::new(),
        }
    }

    fn agent_decision() -> AgentDecision {
        AgentDecision {
            request_item_id: vec![7; 16],
            verdict: AgentVerdict::Approve as i32,
            decided_ms: 1_700_000_010_000,
            device_id: vec![8; 16],
        }
    }

    #[test]
    fn records_of_the_audit_log_are_not_items_of_the_user() {
        for record in [
            agent_request().into_content(),
            agent_decision().into_content(),
        ] {
            assert!(record.is_record());
            assert_eq!(record.kind().domain(), DomainId::Password);
            // Not even the empty query, which matches every item.
            assert!(!record.matches(""));
            assert!(!record.matches("example"));
        }
        assert!(!login().into_content().is_record());
        assert!(login().into_content().matches(""));
        assert_eq!(agent_request().state(), AgentState::Approved);
        assert_eq!(agent_decision().verdict(), AgentVerdict::Approve);
    }

    #[test]
    fn only_waiting_approved_and_signing_in_requests_can_still_change() {
        for state in [
            AgentState::Pending,
            AgentState::Approved,
            AgentState::SigningIn,
        ] {
            assert!(!state.is_final(), "{}", state.name());
        }
        for state in [
            AgentState::Used,
            AgentState::Denied,
            AgentState::Expired,
            AgentState::Cancelled,
            AgentState::Revoked,
            AgentState::SignedIn,
            AgentState::Failed,
        ] {
            assert!(state.is_final(), "{}", state.name());
        }
    }

    #[test]
    fn records_keep_their_tags() {
        // ItemRecord.agent_request = 5, ItemRecord.agent_decision = 6: part of
        // the on-disk format, as the other kinds.
        let mut request = AgentRequest::default();
        request.agent = "a".into();
        assert_eq!(
            request.into_content().to_plaintext().as_slice(),
            [0x2A, 0x03, 0x0A, 0x01, b'a']
        );
        let mut decision = AgentDecision::default();
        decision.verdict = AgentVerdict::Deny as i32;
        assert_eq!(
            decision.into_content().to_plaintext().as_slice(),
            [0x32, 0x02, 0x10, 0x02]
        );
    }
}
