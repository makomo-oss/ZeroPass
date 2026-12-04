//! The daemon's state and what it does with each request.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use zeroize::Zeroizing;
use zp_crypto::{
    Domain, DomainId, HardwareKeyError, HardwareKeyStore, InsecureSoftwareKeyStore, ItemId,
    KEY_LEN, PUBLIC_KEY_LEN, Passkey, Password, RecoveryKey, SealingKey, Totp, seal_to,
};
use zp_ipc::RelayEnd;
use zp_ipc::proto::{self, ErrorCode, request, response};
use zp_vault::model::Content;
use zp_vault::{Clock, CreateOptions, KdfChoice, Place, Vault, VaultError};

use crate::broker::Agents;
use crate::convert::{self, NewItem, bad_request, domain_name, locked, vault_error};
use crate::port::{self, KeyAgentPort};

/// Which key store protects the TOTP and passkey domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyStoreChoice {
    /// The platform's hardware key store, if this device has one.
    Platform,
    /// None: password domain only.
    None,
    /// The development-only software key store, kept in a file beside the vault.
    InsecureSoftware,
}

/// Which of the daemon's processes this is, and so which vault keys it may
/// ever hold (ADR-0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// The process the clients talk to. Holds the password domain only.
    Front,
    /// The worker of one hardware-bound domain. Holds that domain only.
    Domain(DomainId),
    /// A short-lived process for what needs the keys of every domain at
    /// once: creating, recovering and joining a vault, admitting a device,
    /// the recovery kit, revoking a device.
    Whole,
}

impl Scope {
    /// Whether a process of this scope may hold the keys of `domain`.
    pub(crate) fn holds(self, domain: DomainId) -> bool {
        match self {
            Scope::Whole => true,
            Scope::Front => domain == DomainId::Password,
            Scope::Domain(own) => own == domain,
        }
    }

    /// The word for this scope on the command line and in messages.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Scope::Front => "front",
            Scope::Domain(domain) => domain_name(domain),
            Scope::Whole => "whole",
        }
    }
}

/// Where the vault file is kept.
pub(crate) enum Storage {
    /// On disk, at this path: the daemon opens and writes it itself.
    File(PathBuf),
    /// In memory only. The vault arrives as an image ([`Service::load_image`])
    /// and whoever embeds the service stores every new image (ADR-0012).
    Image,
}

/// What tells one state of an open vault from another: a vault kept in
/// memory needs storing when its revision differs from the stored one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Revision {
    vault_id: zp_crypto::VaultId,
    device_id: zp_crypto::DeviceId,
    changes: u64,
}

impl Revision {
    fn of(vault: &Vault) -> Self {
        Self {
            vault_id: vault.vault_id(),
            device_id: vault.device_id(),
            changes: vault.changes(),
        }
    }
}

pub(crate) type Reply = Result<response::Body, proto::Error>;

/// The associated data of a vault key sealed for another process of the daemon.
fn transfer_context(domain: DomainId, epoch: u32) -> Vec<u8> {
    let mut context = b"zeropass/v1/key-transfer".to_vec();
    context.push(domain.as_u8());
    context.extend_from_slice(&epoch.to_be_bytes());
    context
}

fn internal(message: impl Into<String>) -> proto::Error {
    proto::Error::new(ErrorCode::Internal, message)
}

fn done() -> Reply {
    Ok(response::Body::Done(proto::Done {}))
}

fn counts(summary: &zp_vault::export::ExportSummary) -> proto::ItemCounts {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    proto::ItemCounts {
        logins: count(summary.logins),
        notes: count(summary.notes),
        totp: count(summary.totp),
        passkeys: count(summary.passkeys),
    }
}

/// An export error as the clients see it.
fn export_error(error: zp_vault::export::ExportError) -> proto::Error {
    use zp_vault::export::ExportError;
    match error {
        ExportError::WeakPassphrase => {
            proto::Error::new(ErrorCode::WeakPassword, error.to_string())
        }
        ExportError::WrongPassphrase => {
            proto::Error::new(ErrorCode::WrongPassword, error.to_string())
        }
        ExportError::NotAnExport | ExportError::UnsupportedVersion(_) | ExportError::Damaged => {
            proto::Error::new(ErrorCode::InvalidInput, error.to_string())
        }
        ExportError::Vault(error) => vault_error(error),
        ExportError::Crypto(error) => internal(error.to_string()),
    }
}

pub(crate) fn log(message: &str) {
    let _ = writeln!(io::stderr(), "zp-vaultd: {message}");
}

/// The one vault this daemon serves. `None` until the file exists and a request
/// needed it.
#[derive(Default)]
pub(crate) struct State {
    pub(crate) vault: Option<Vault>,
    /// The pairing offer that waits for the other device, if any.
    pub(crate) offer: Option<crate::pairing::PendingOffer>,
    /// The sign-in requests of AI agents and their grants
    /// (`docs/spec/broker.md`). Only in the process that holds the password
    /// domain do they ever hold anything.
    pub(crate) agents: Agents,
}

/// One process's hold on the vault: the vault file and the keys of the domains
/// this process may have (its [`Scope`]).
pub(crate) struct Service {
    pub(crate) storage: Storage,
    pub(crate) key_store: KeyStoreChoice,
    pub(crate) scope: Scope,
    /// The way to the platform's hardware key store.
    port: Arc<dyn KeyAgentPort>,
    /// Receives the vault keys other processes of the daemon hand to this one.
    sealing: SealingKey,
    state: Mutex<State>,
}

impl Service {
    pub(crate) fn new(
        storage: Storage,
        key_store: KeyStoreChoice,
        scope: Scope,
        port: Arc<dyn KeyAgentPort>,
    ) -> Result<Self, proto::Error> {
        Ok(Self {
            storage,
            key_store,
            scope,
            port,
            sealing: SealingKey::generate().map_err(|error| internal(error.to_string()))?,
            state: Mutex::new(State::default()),
        })
    }

    /// Fails unless this process may hold the keys of every domain.
    pub(crate) fn whole(&self) -> Result<(), proto::Error> {
        if self.scope == Scope::Whole {
            Ok(())
        } else {
            Err(internal("this process does not hold every domain"))
        }
    }

    /// Fails unless this process may hold the keys of `domain`.
    fn holds(&self, domain: DomainId) -> Result<(), proto::Error> {
        if self.scope.holds(domain) {
            Ok(())
        } else {
            Err(internal(format!(
                "the {} process does not hold the {} domain",
                self.scope.name(),
                domain_name(domain)
            )))
        }
    }

    /// Forgets the open vault file: another process has replaced what it
    /// holds (recovery gives this copy a new identity).
    pub(crate) fn reset(&self) {
        *self.state() = State::default();
    }

    /// Whether the vault file exists.
    pub(crate) fn exists(&self) -> bool {
        self.state().vault.is_some() || self.on_disk()
    }

    /// Whether the vault file is on disk (never, for a vault kept in memory).
    pub(crate) fn on_disk(&self) -> bool {
        matches!(&self.storage, Storage::File(path) if path.exists())
    }

    /// Where a new vault file goes.
    pub(crate) fn place(&self) -> Place<'_> {
        match &self.storage {
            Storage::File(path) => Place::File(path),
            Storage::Image => Place::Memory,
        }
    }

    /// Opens the vault kept in memory from `image`, replacing whatever was
    /// open (and its keys). An empty image means that there is no vault yet.
    pub(crate) fn load_image(&self, image: &[u8]) -> Result<(), proto::Error> {
        let vault = if image.is_empty() {
            None
        } else {
            Some(Vault::open_image(image, Clock::system()).map_err(vault_error)?)
        };
        *self.state() = State {
            vault,
            ..State::default()
        };
        Ok(())
    }

    /// The revision of the open vault; `None` if there is no vault.
    pub(crate) fn revision(&self) -> Result<Option<Revision>, proto::Error> {
        Ok(self.state().vault.as_ref().map(Revision::of))
    }

    /// The image of the open vault and its revision, if the vault differs
    /// from `stored`. `None` if it does not, or if there is no vault.
    pub(crate) fn image_if_changed(
        &self,
        stored: Option<Revision>,
    ) -> Result<Option<(Revision, Vec<u8>)>, proto::Error> {
        let mut state = self.state();
        let Some(vault) = state.vault.as_mut() else {
            return Ok(None);
        };
        let revision = Revision::of(vault);
        if stored == Some(revision) {
            return Ok(None);
        }
        let image = vault.image().map_err(vault_error)?;
        Ok(Some((revision, image)))
    }

    /// The public key to seal a vault key to that is meant for this process.
    pub(crate) fn import_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        *self.sealing.public_bytes()
    }

    /// Hands the unlocked `domain` to another process of the daemon: its slot
    /// key, sealed to the key that process gave.
    pub(crate) fn export(
        &self,
        domain: DomainId,
        to: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<(u32, Vec<u8>), proto::Error> {
        let mut state = self.state();
        let vault = self.vault(&mut state)?;
        let (epoch, key) = match domain {
            DomainId::Password => vault.export_slot_key::<Password>(),
            DomainId::Totp => vault.export_slot_key::<Totp>(),
            DomainId::Passkey => vault.export_slot_key::<Passkey>(),
        }
        .map_err(vault_error)?;
        let sealed = seal_to(to, &transfer_context(domain, epoch), key.as_slice())
            .map_err(|error| internal(error.to_string()))?;
        Ok((epoch, sealed))
    }

    /// Unlocks `domain` with the slot key another process of the daemon
    /// sealed to [`Self::import_key`].
    pub(crate) fn import(
        &self,
        domain: DomainId,
        epoch: u32,
        sealed: &[u8],
    ) -> Result<(), proto::Error> {
        self.holds(domain)?;
        let key = self
            .sealing
            .open(&transfer_context(domain, epoch), sealed)
            .map_err(|_| internal("the handed-over key could not be opened"))?;
        let key: &[u8; KEY_LEN] = key
            .as_slice()
            .try_into()
            .map_err(|_| internal("the handed-over key has the wrong length"))?;
        let mut state = self.state();
        let vault = self.vault(&mut state)?;
        match domain {
            DomainId::Password => vault.adopt_slot_key::<Password>(epoch, key),
            DomainId::Totp => vault.adopt_slot_key::<Totp>(epoch, key),
            DomainId::Passkey => vault.adopt_slot_key::<Passkey>(epoch, key),
        }
        .map_err(vault_error)
    }

    /// The domain a live item is stored in, which needs no key.
    pub(crate) fn item_domain(&self, id: &[u8]) -> Result<DomainId, proto::Error> {
        let id = convert::item_id(id)?;
        let mut state = self.state();
        Self::domain_of(self.vault(&mut state)?, id)
    }

    /// Checks that a login belongs to the page the extension names
    /// (`docs/spec/extension.md` §4), for a request another process answers.
    pub(crate) fn bridge_check(
        &self,
        origin: &str,
        top: &str,
        item_id: &[u8],
    ) -> Result<(), proto::Error> {
        let mut state = self.state();
        crate::bridge::check(self.vault(&mut state)?, origin, top, item_id)
    }

    /// The login whose one-time code may be filled now, signing in for an
    /// AI agent (`docs/spec/broker.md` §7.5): the front verifies the user,
    /// then takes the code.
    pub(crate) fn agent_code_for(
        &self,
        request: &proto::BridgeAgentTotp,
    ) -> Result<Vec<u8>, proto::Error> {
        let mut state = self.state();
        let (vault, agents) = self.vault_and_agents(&mut state)?;
        agents.code_for(vault, request)
    }

    /// Whether the sign-in request `id` waits for an answer that may be an
    /// approval (`docs/spec/broker.md` §6.2): only then is the user verified.
    pub(crate) fn agent_may_approve(&self, id: &[u8]) -> Result<bool, proto::Error> {
        let mut state = self.state();
        let (vault, agents) = self.vault_and_agents(&mut state)?;
        agents.may_approve(vault, id)
    }

    /// Approves or denies a sign-in request; approves only if the user was
    /// `verified` for it, as [`Self::agent_may_approve`] asked.
    pub(crate) fn agent_decide(&self, decide: &proto::AgentDecide, verified: bool) -> Reply {
        let mut state = self.state();
        let (vault, agents) = self.vault_and_agents(&mut state)?;
        agents.decide(vault, &decide.request_id, decide.approve, verified)
    }

    /// Checks the master password and unlocks nothing: the user's
    /// verification on a device without a hardware key store
    /// (`docs/spec/broker.md` §6.2).
    pub(crate) fn verify_master_password(&self, password: &str) -> Result<(), proto::Error> {
        if password.is_empty() {
            return Err(proto::Error::new(
                ErrorCode::WrongPassword,
                "approving on this device needs the master password",
            ));
        }
        let mut state = self.state();
        self.vault(&mut state)?
            .verify_master_password(password)
            .map_err(vault_error)
    }

    /// Whether the vault has `domain`. `false` if there is no vault yet.
    pub(crate) fn has_domain(&self, domain: DomainId) -> Result<bool, proto::Error> {
        if !self.exists() {
            return Ok(false);
        }
        let mut state = self.state();
        self.vault(&mut state)?
            .has_domain(domain)
            .map_err(vault_error)
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        // A panic in a request must not take the daemon's other clients with it.
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Locks the domains that have been idle for too long. Called periodically,
    /// so that keys do not stay in memory while nobody asks for anything.
    pub(crate) fn tick(&self) {
        let mut state = self.state();
        Self::expire_offer(&mut state);
        let State { vault, agents, .. } = &mut *state;
        if let Some(vault) = vault.as_mut() {
            // Ends the requests of AI agents that ran out of time, and every
            // one of them if the password domain locked itself.
            agents.tick(vault);
            vault.enforce_auto_lock();
        }
    }

    /// Wipes every key.
    pub(crate) fn lock_all(&self) {
        let mut state = self.state();
        let State { vault, agents, .. } = &mut *state;
        if let Some(vault) = vault.as_mut() {
            // The records of the grants it ends are written while they can be.
            agents.lock(vault);
            vault.lock_all();
        }
    }

    /// The file of the development-only software key store: beside the vault
    /// file, and nowhere for a vault kept in memory.
    pub(crate) fn dev_key_path(&self) -> Option<PathBuf> {
        match &self.storage {
            Storage::File(path) => Some(path.with_extension("devkey")),
            Storage::Image => None,
        }
    }

    /// Removes the development-only software key store after a failed
    /// creation, so that the next attempt starts afresh.
    pub(crate) fn forget_dev_key(&self) {
        if self.key_store == KeyStoreChoice::InsecureSoftware
            && let Some(path) = self.dev_key_path()
        {
            let _ = std::fs::remove_file(path);
        }
    }

    /// The key store for the TOTP and passkey domains; `None` if this device
    /// has none. With `create`, the store's key is created if it is missing.
    pub(crate) fn hardware(
        &self,
        create: bool,
    ) -> Result<Option<Box<dyn HardwareKeyStore>>, proto::Error> {
        self.hardware_or_why(create).map(Result::ok)
    }

    /// The key store for a new vault file (created or joined). Fails with
    /// `HARDWARE_UNAVAILABLE` if the platform's store cannot be used, unless the
    /// user chose to go on without it (`without_hardware`): a vault file must
    /// not lose its TOTP and passkey domains silently (ADR-0011). A daemon
    /// started without a key store on purpose goes on as before.
    pub(crate) fn hardware_for_new_vault(
        &self,
        without_hardware: bool,
    ) -> Result<Option<Box<dyn HardwareKeyStore>>, proto::Error> {
        match self.hardware_or_why(true)? {
            Ok(store) => Ok(Some(store)),
            Err(why) if self.key_store == KeyStoreChoice::Platform && !without_hardware => {
                Err(proto::Error::new(
                    ErrorCode::HardwareUnavailable,
                    format!(
                        "the hardware key store cannot be used ({why}): set it up (Windows \
                        Hello: a PIN) and try again, or go on without it, and this device \
                        has no one-time codes and passkeys until it gets their keys"
                    ),
                ))
            }
            Err(_) => Ok(None),
        }
    }

    /// Like [`Self::hardware`]; `Ok(Err)` says why this device has no key store.
    pub(crate) fn hardware_or_why(
        &self,
        create: bool,
    ) -> Result<Result<Box<dyn HardwareKeyStore>, String>, proto::Error> {
        let missing = |why: &str| Ok(Err(why.to_owned()));
        match self.key_store {
            KeyStoreChoice::None => missing("the daemon was started without one"),
            KeyStoreChoice::Platform => match port::key_store(&self.port, create) {
                Ok(store) => Ok(store),
                Err(HardwareKeyError::UserCancelled) => Err(proto::Error::new(
                    ErrorCode::UserCancelled,
                    HardwareKeyError::UserCancelled.to_string(),
                )),
                Err(error) => Err(internal(error.to_string())),
            },
            KeyStoreChoice::InsecureSoftware => {
                let Some(path) = self.dev_key_path() else {
                    return missing("the software key store needs a vault file on disk");
                };
                let store = if create {
                    let store = InsecureSoftwareKeyStore::generate()
                        .map_err(|error| internal(error.to_string()))?;
                    std::fs::write(&path, store.key_bytes().as_slice())
                        .map_err(|error| internal(format!("{}: {error}", path.display())))?;
                    store
                } else {
                    let bytes = match std::fs::read(&path) {
                        Ok(bytes) => Zeroizing::new(bytes),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            return missing("the software key store file is missing");
                        }
                        Err(error) => {
                            return Err(internal(format!("{}: {error}", path.display())));
                        }
                    };
                    let key: &[u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                        internal("the software key store file is malformed".to_owned())
                    })?;
                    InsecureSoftwareKeyStore::from_key_bytes(key)
                };
                Ok(Ok(Box::new(store)))
            }
        }
    }

    /// The open vault, as [`Self::vault`] gives it, and the requests of AI
    /// agents beside it.
    pub(crate) fn vault_and_agents<'s>(
        &self,
        state: &'s mut State,
    ) -> Result<(&'s mut Vault, &'s mut Agents), proto::Error> {
        self.vault(state)?;
        match state {
            State {
                vault: Some(vault),
                agents,
                ..
            } => Ok((vault, agents)),
            State { vault: None, .. } => Err(vault_error(VaultError::NotFound)),
        }
    }

    /// The open vault, opening the file on first use.
    pub(crate) fn vault<'s>(&self, state: &'s mut State) -> Result<&'s mut Vault, proto::Error> {
        let vault = match state.vault.take() {
            Some(vault) => vault,
            None => match &self.storage {
                Storage::File(path) if path.exists() => Vault::open(path).map_err(vault_error)?,
                // A vault kept in memory is open from its image, or there is none.
                _ => return Err(vault_error(VaultError::NotFound)),
            },
        };
        Ok(state.vault.insert(vault))
    }

    fn status(&self, state: &mut State) -> Result<proto::StatusReply, proto::Error> {
        let agent_approver = state.agents.approver();
        if state.vault.is_none() && !self.on_disk() {
            return Ok(proto::StatusReply {
                sandboxed: zp_sandbox::is_sandboxed(),
                pid: std::process::id(),
                agent_approver,
                ..proto::StatusReply::default()
            });
        }
        let vault = self.vault(state)?;
        let mut domains = Vec::new();
        for domain in DomainId::ALL {
            domains.push(proto::DomainStatus {
                domain: convert::domain_to_proto(domain) as i32,
                available: vault.has_domain(domain).map_err(vault_error)?,
                unlocked: vault.is_unlocked(domain),
                elsewhere: vault.domain_elsewhere(domain).map_err(vault_error)?,
            });
        }
        Ok(proto::StatusReply {
            vault_exists: true,
            vault_id: vault.vault_id().as_bytes().to_vec(),
            device_id: vault.device_id().as_bytes().to_vec(),
            domains,
            has_recovery_kit: vault.has_recovery_kit().map_err(vault_error)?,
            sandboxed: zp_sandbox::is_sandboxed(),
            pid: std::process::id(),
            agent_approver,
        })
    }

    fn create_vault(&self, state: &mut State, request: &proto::CreateVault) -> Reply {
        self.whole()?;
        if state.vault.is_some() || self.on_disk() {
            return Err(vault_error(VaultError::AlreadyExists));
        }
        let hardware = self.hardware_for_new_vault(request.without_hardware)?;
        let options = CreateOptions {
            device_name: Some(request.device_name.trim().to_owned())
                .filter(|name| !name.is_empty()),
            ..CreateOptions::default()
        };
        let created = Vault::create_in(
            self.place(),
            &request.master_password,
            hardware.as_deref(),
            options,
        );
        match created {
            Ok(vault) => state.vault = Some(vault),
            Err(error) => {
                self.forget_dev_key();
                return Err(vault_error(error));
            }
        }
        self.status(state).map(response::Body::Status)
    }

    /// `SetUpDomain`: makes the TOTP or passkey domain on this device, for a
    /// vault that has it nowhere (ADR-0011 §2). Needs the password domain
    /// (the device signing key) and the key store, which verifies the user.
    fn set_up_domain(&self, state: &mut State, request: &proto::SetUpDomain) -> Reply {
        self.whole()?;
        let domain = convert::domain_from_proto(request.domain)?;
        let vault = self.vault(state)?;
        // What is wrong comes before Windows Hello asks.
        if vault.has_domain(domain).map_err(vault_error)? {
            return Err(vault_error(VaultError::DomainPresent(domain)));
        }
        if vault.domain_elsewhere(domain).map_err(vault_error)? {
            return Err(vault_error(VaultError::DomainElsewhere(domain)));
        }
        let hardware = match self.hardware_or_why(true)? {
            Ok(hardware) => hardware,
            Err(why) => {
                return Err(proto::Error::new(
                    ErrorCode::HardwareUnavailable,
                    format!(
                        "the hardware key store cannot be used ({why}): set up Windows Hello \
                        (a PIN) first"
                    ),
                ));
            }
        };
        let vault = self.vault(state)?;
        match domain {
            DomainId::Totp => vault.set_up_domain::<Totp>(hardware.as_ref()),
            DomainId::Passkey => vault.set_up_domain::<Passkey>(hardware.as_ref()),
            DomainId::Password => {
                return Err(bad_request(
                    "only the TOTP and passkey domains are set up later",
                ));
            }
        }
        .map_err(vault_error)?;
        self.status(state).map(response::Body::Status)
    }

    fn recover_vault(&self, state: &mut State, request: &proto::RecoverVault) -> Reply {
        self.whole()?;
        let image = match &self.storage {
            Storage::File(path) if path.exists() => None,
            Storage::Image if state.vault.is_some() => Some(
                state
                    .vault
                    .as_mut()
                    .map(Vault::image)
                    .transpose()
                    .map_err(vault_error)?,
            ),
            _ => return Err(vault_error(VaultError::NotFound)),
        };
        let recovery_key = RecoveryKey::from_code(&request.recovery_key)
            .map_err(|error| vault_error(error.into()))?;
        let hardware = self.hardware(true)?;
        let options = CreateOptions::default();
        let new_password = &request.new_master_password;
        let vault = match (&self.storage, image.flatten()) {
            (Storage::File(path), _) => {
                // Recovery gives this copy a new device identity: what is open is stale.
                state.vault = None;
                Vault::recover(
                    path,
                    &recovery_key,
                    new_password,
                    hardware.as_deref(),
                    options,
                )
            }
            // In memory the open vault stays until the recovered one replaces it.
            (Storage::Image, Some(image)) => Vault::recover_image(
                &image,
                &recovery_key,
                new_password,
                hardware.as_deref(),
                options,
            ),
            (Storage::Image, None) => return Err(vault_error(VaultError::NotFound)),
        }
        .map_err(vault_error)?;
        state.vault = Some(vault);
        self.status(state).map(response::Body::Status)
    }

    fn unlock(&self, state: &mut State, request: &proto::Unlock) -> Reply {
        let domain = convert::domain_from_proto(request.domain)?;
        self.holds(domain)?;
        let (vault, agents) = self.vault_and_agents(state)?;
        if domain == DomainId::Password {
            vault
                .unlock_password(&request.master_password)
                .map_err(vault_error)?;
            // Writes what happened to the requests of AI agents while the
            // domain was locked.
            agents.unlocked(vault);
            return done();
        }
        if !vault.has_domain(domain).map_err(vault_error)? {
            return Err(vault_error(VaultError::DomainUnavailable(domain)));
        }
        let hardware = self.hardware_or_why(false)?.map_err(|why| {
            proto::Error::about(
                ErrorCode::HardwareUnavailable,
                convert::domain_to_proto(domain),
                format!("no hardware key store is available to unlock this domain: {why}"),
            )
        })?;
        match domain {
            DomainId::Totp => vault.unlock_hardware::<Totp>(hardware.as_ref()),
            _ => vault.unlock_hardware::<Passkey>(hardware.as_ref()),
        }
        .map_err(vault_error)?;
        done()
    }

    fn list_items(&self, state: &mut State, request: &proto::ListItems) -> Reply {
        /// The items that match `query`, and how many the keys held here do
        /// not open (ADR-0011).
        fn list<D: Domain>(
            vault: &mut Vault,
            query: &str,
        ) -> Result<(Vec<(ItemId, Content)>, usize), VaultError> {
            let (mut items, unreadable) = vault.list_readable::<D>()?;
            if !query.is_empty() {
                items.retain(|(_, content)| content.matches(query));
            }
            Ok((items, unreadable))
        }
        let vault = self.vault(state)?;
        let (mut items, unreadable) = match convert::domain_from_proto(request.domain)? {
            DomainId::Password => list::<Password>(vault, &request.query),
            DomainId::Totp => list::<Totp>(vault, &request.query),
            DomainId::Passkey => list::<Passkey>(vault, &request.query),
        }
        .map_err(vault_error)?;
        // The audit log of the agent broker is not among the user's items.
        items.retain(|(_, content)| !content.is_record());
        items.sort_by(|a, b| a.1.title().cmp(b.1.title()).then(a.0.cmp(&b.0)));
        Ok(response::Body::Items(proto::Items {
            items: items
                .iter()
                .filter_map(|(id, content)| convert::summary(*id, content))
                .collect(),
            unreadable: u32::try_from(unreadable).unwrap_or(u32::MAX),
        }))
    }

    /// The domain an item is stored in.
    fn domain_of(vault: &Vault, id: ItemId) -> Result<DomainId, proto::Error> {
        vault
            .item_domain(id)
            .map_err(vault_error)?
            .ok_or_else(|| vault_error(VaultError::ItemNotFound))
    }

    fn get_item(&self, state: &mut State, request: &proto::GetItem) -> Reply {
        let id = convert::item_id(&request.item_id)?;
        let vault = self.vault(state)?;
        let content = match Self::domain_of(vault, id)? {
            DomainId::Password => vault.get_content::<Password>(id),
            DomainId::Totp => vault.get_content::<Totp>(id),
            DomainId::Passkey => vault.get_content::<Passkey>(id),
        }
        .map_err(vault_error)?;
        Ok(response::Body::Item(convert::item(id, &content)?))
    }

    fn add_item(&self, state: &mut State, request: proto::AddItem) -> Reply {
        let item = convert::new_item(request.item)?;
        let vault = self.vault(state)?;
        // Report a locked domain before a missing one would be reported as an
        // internal error by the insert.
        Self::require_domain(vault, item.domain())?;
        let id = match item {
            NewItem::Login(login) => vault.insert(login),
            NewItem::Note(note) => vault.insert(note),
            NewItem::Totp(entry) => vault.insert(entry),
        }
        .map_err(vault_error)?;
        Ok(response::Body::ItemAdded(proto::ItemAdded {
            item_id: id.as_bytes().to_vec(),
        }))
    }

    fn update_item(&self, state: &mut State, request: proto::UpdateItem) -> Reply {
        let id = convert::item_id(&request.item_id)?;
        let item = convert::new_item(request.item)?;
        let vault = self.vault(state)?;
        Self::not_a_record(vault, id)?;
        match item {
            NewItem::Login(login) => vault.update(id, login),
            NewItem::Note(note) => vault.update(id, note),
            NewItem::Totp(entry) => vault.update(id, entry),
        }
        .map_err(vault_error)?;
        done()
    }

    fn delete_item(&self, state: &mut State, request: &proto::DeleteItem) -> Reply {
        let id = convert::item_id(&request.item_id)?;
        let vault = self.vault(state)?;
        Self::not_a_record(vault, id)?;
        match Self::domain_of(vault, id)? {
            DomainId::Password => vault.delete::<Password>(id),
            DomainId::Totp => vault.delete::<Totp>(id),
            DomainId::Passkey => vault.delete::<Passkey>(id),
        }
        .map_err(vault_error)?;
        done()
    }

    /// Fails with `ITEM_NOT_FOUND` if `id` is a record of the audit log:
    /// those are not the user's items, and only the daemon writes them.
    fn not_a_record(vault: &mut Vault, id: ItemId) -> Result<(), proto::Error> {
        if Self::domain_of(vault, id)? == DomainId::Password
            && vault
                .get_content::<Password>(id)
                .map_err(vault_error)?
                .is_record()
        {
            return Err(vault_error(VaultError::ItemNotFound));
        }
        Ok(())
    }

    fn totp_code(&self, state: &mut State, request: &proto::TotpCode) -> Reply {
        let id = convert::item_id(&request.item_id)?;
        let vault = self.vault(state)?;
        let code = vault.totp_code(id).map_err(vault_error)?;
        Ok(response::Body::TotpCode(proto::TotpCodeReply {
            code: code.as_str().to_owned(),
            seconds_remaining: code.seconds_remaining(),
        }))
    }

    /// Fails unless the vault has `domain`.
    fn require_domain(vault: &Vault, domain: DomainId) -> Result<(), proto::Error> {
        if vault.has_domain(domain).map_err(vault_error)? {
            Ok(())
        } else {
            Err(vault_error(VaultError::DomainUnavailable(domain)))
        }
    }

    /// Fails with `Locked` for the first domain of the vault that is not
    /// unlocked: some operations need all of them.
    pub(crate) fn require_every_domain(vault: &mut Vault) -> Result<(), proto::Error> {
        for domain in DomainId::ALL {
            if vault.has_domain(domain).map_err(vault_error)? && !vault.is_unlocked(domain) {
                return Err(locked(domain));
            }
        }
        Ok(())
    }

    fn create_recovery_kit(&self, state: &mut State, request: proto::CreateRecoveryKit) -> Reply {
        self.whole()?;
        let vault = self.vault(state)?;
        if vault.has_recovery_kit().map_err(vault_error)? && !request.replace {
            return Err(proto::Error::new(
                ErrorCode::RecoveryKitExists,
                "a recovery kit already exists; replacing it invalidates the old recovery key",
            ));
        }
        Self::require_every_domain(vault)?;
        let recovery_key = vault.create_recovery_kit().map_err(vault_error)?;
        Ok(response::Body::RecoveryKit(proto::RecoveryKit {
            recovery_key: recovery_key.to_code().as_str().to_owned(),
        }))
    }

    fn export_vault(&self, state: &mut State, request: &proto::ExportVault) -> Reply {
        self.whole()?;
        let params = zp_crypto::KdfParams::calibrate(std::time::Duration::from_millis(500))
            .map_err(|error| internal(error.to_string()))?;
        let vault = self.vault(state)?;
        let (data, summary) = vault
            .export_encrypted(&request.passphrase, &params)
            .map_err(export_error)?;
        Ok(response::Body::Exported(proto::Exported {
            data,
            counts: Some(counts(&summary)),
        }))
    }

    fn import_export(&self, state: &mut State, request: &proto::ImportExport) -> Reply {
        self.whole()?;
        let vault = self.vault(state)?;
        let summary = vault
            .import_encrypted(&request.data, &request.passphrase)
            .map_err(export_error)?;
        Ok(response::Body::ImportedItems(proto::ImportedItems {
            counts: Some(counts(&summary)),
        }))
    }

    fn list_devices(&self, state: &mut State) -> Reply {
        let vault = self.vault(state)?;
        let registry = vault.registry().map_err(vault_error)?;
        let vector = vault.version_vector().map_err(vault_error)?;
        let own = vault.device_id();
        let devices = registry
            .records()
            .map(|record| {
                let state = if registry.is_revoked(&record.device_id) {
                    proto::DeviceState::Revoked
                } else if record.device_id == own {
                    proto::DeviceState::ThisDevice
                } else {
                    proto::DeviceState::Active
                };
                proto::Device {
                    device_id: record.device_id.as_bytes().to_vec(),
                    name: record.name.clone(),
                    state: state as i32,
                    changes_held: vector.get(&record.device_id),
                }
            })
            .collect();
        Ok(response::Body::Devices(proto::Devices { devices }))
    }

    fn revoke_device(&self, state: &mut State, request: &proto::RevokeDevice) -> Reply {
        self.whole()?;
        let id = convert::device_id(&request.device_id)?;
        let vault = self.vault(state)?;
        Self::revocable(vault, id, request.even_without_keys)?;
        Self::require_every_domain(vault)?;
        vault.revoke_device(id).map_err(vault_error)?;
        done()
    }

    /// Fails unless `id` is another device of the vault that is not revoked,
    /// and, unless `even_without_keys`, this device has every hardware-bound
    /// domain that other devices seem to have (ADR-0011).
    fn revocable(
        vault: &Vault,
        id: zp_crypto::DeviceId,
        even_without_keys: bool,
    ) -> Result<(), proto::Error> {
        let not_found = |message: &str| proto::Error::new(ErrorCode::DeviceNotFound, message);
        let registry = vault.registry().map_err(vault_error)?;
        if id == vault.device_id() {
            return Err(vault_error(VaultError::CannotRevokeSelf));
        }
        if !registry.records().any(|record| record.device_id == id) {
            return Err(not_found("no device of this vault has that identifier"));
        }
        if registry.is_revoked(&id) {
            return Err(not_found("that device has already been revoked"));
        }
        let at_risk = vault.domains_at_risk().map_err(vault_error)?;
        if !even_without_keys && !at_risk.is_empty() {
            let names: Vec<&str> = at_risk.into_iter().map(domain_name).collect();
            return Err(proto::Error::new(
                ErrorCode::KeysAtRisk,
                format!(
                    "this device does not have the {} keys that other devices seem to have: \
                    revoking from here does not replace them, and loses them if that device \
                    holds the last copy; revoke from a device that has every part of the vault",
                    names.join(" and ")
                ),
            ));
        }
        Ok(())
    }

    fn dispatch(&self, state: &mut State, request: request::Body) -> Reply {
        use request::Body;
        match request {
            Body::Hello(_) => Err(bad_request("Hello was already sent")),
            Body::Status(_) => self.status(state).map(response::Body::Status),
            Body::CreateVault(request) => self.create_vault(state, &request),
            Body::RecoverVault(request) => self.recover_vault(state, &request),
            Body::Unlock(request) => self.unlock(state, &request),
            Body::Lock(request) => {
                let domain = request.domain.map(convert::domain_from_proto).transpose()?;
                let (vault, agents) = self.vault_and_agents(state)?;
                if domain.is_none_or(|domain| domain == DomainId::Password) {
                    agents.lock(vault);
                }
                match domain {
                    Some(domain) => vault.lock(domain),
                    None => vault.lock_all(),
                }
                done()
            }
            Body::ListItems(request) => self.list_items(state, &request),
            Body::GetItem(request) => self.get_item(state, &request),
            Body::AddItem(request) => self.add_item(state, request),
            Body::UpdateItem(request) => self.update_item(state, request),
            Body::DeleteItem(request) => self.delete_item(state, &request),
            Body::TotpCode(request) => self.totp_code(state, &request),
            Body::ChangeMasterPassword(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                vault
                    .change_master_password(&request.current, &request.new, KdfChoice::default())
                    .map_err(vault_error)?;
                // What the old password unlocked does not stay open under the new one.
                agents.lock(vault);
                vault.lock(DomainId::Password);
                done()
            }
            Body::CreateRecoveryKit(request) => self.create_recovery_kit(state, request),
            Body::ExportVault(request) => self.export_vault(state, &request),
            Body::ImportExport(request) => self.import_export(state, &request),
            Body::ListDevices(_) => self.list_devices(state),
            Body::RevokeDevice(request) => self.revoke_device(state, &request),
            Body::SetUpDomain(request) => self.set_up_domain(state, &request),
            Body::Shutdown(_) => {
                let State { vault, agents, .. } = state;
                if let Some(vault) = vault.as_mut() {
                    agents.lock(vault);
                    vault.lock_all();
                }
                done()
            }
            Body::PairOffer(request) => self.pair_offer(state, &request),
            Body::AgentLogins(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.logins(vault, &request)
            }
            Body::AgentRequestLogin(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.request(vault, &request)
            }
            Body::AgentRequestStatus(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.status(vault, &request.request_id)
            }
            Body::AgentCancel(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.cancel(vault, &request.request_id)
            }
            Body::AgentPending(_) => {
                let State { vault, agents, .. } = state;
                agents.pending(vault.as_mut())
            }
            // The user is verified first, where the clients connect: there
            // is no approving without that (`Self::agent_decide`).
            Body::AgentDecide(_) => Err(bad_request(
                "a decision on a sign-in request is not one this process answers",
            )),
            Body::AgentLog(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.audit_log(vault, request.limit)
            }
            Body::AgentRevoke(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.revoke(vault, &request.request_id)
            }
            Body::SyncApply(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                let (reply, written) = crate::sync::apply(vault, &request)?;
                // Decisions on sign-in requests made on other devices.
                agents.synced(vault, &written);
                Ok(reply)
            }
            Body::BridgeFind(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                let mut reply = crate::bridge::find(vault, &request)?;
                if let response::Body::BridgeLogins(logins) = &mut reply {
                    logins.agent = agents.may_start(vault, &request.origin, &request.top_origin);
                }
                Ok(reply)
            }
            Body::BridgeAgentFill(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.fill(vault, &request)
            }
            Body::BridgeAgentStart(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.start(vault, &request)
            }
            Body::BridgeAgentNext(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.next(vault, &request)
            }
            Body::BridgeAgentEnd(request) => {
                let (vault, agents) = self.vault_and_agents(state)?;
                agents.finish(vault, &request)
            }
            Body::BridgeFill(request) => crate::bridge::fill(self.vault(state)?, &request),
            Body::BridgeCompare(request) => crate::bridge::compare(self.vault(state)?, &request),
            Body::BridgeSave(request) => crate::bridge::save(self.vault(state)?, &request),
            Body::BridgeUpdate(request) => crate::bridge::update(self.vault(state)?, &request),
            // Only where the passkey domain may be: the private keys are
            // decrypted nowhere else.
            Body::PasskeyCreate(request) => {
                self.holds(DomainId::Passkey)?;
                crate::passkey::create(self.vault(state)?, &request)
            }
            Body::PasskeyGet(request) => {
                self.holds(DomainId::Passkey)?;
                crate::passkey::get(self.vault(state)?, &request)
            }
            // These start a relay and do not arrive here.
            Body::PairAdmit(_) | Body::PairJoin(_) | Body::PairReceiveKeys(_) => {
                Err(bad_request("this request needs a relay"))
            }
            // These belong to a relay that is already running.
            Body::RelayAttach(_)
            | Body::LinkData(_)
            | Body::PairConfirm(_)
            | Body::KeyAgentReply(_) => Err(bad_request("there is no relay on this connection")),
            // The key agent attaches to the process the clients talk to; the
            // sync daemon's requests are not this daemon's.
            Body::KeyAgentAttach(_)
            | Body::SyncdStatus(_)
            | Body::SyncNow(_)
            | Body::PairListen(_)
            | Body::PairConnect(_) => {
                Err(bad_request("that request is not one this process answers"))
            }
            request => crate::sync::handle(self.vault(state)?, request),
        }
    }
}

impl Service {
    /// Answers one request with what this process holds. Who may ask what
    /// is decided where the clients connect (`front`).
    pub(crate) fn serve(&self, request: request::Body) -> response::Body {
        let mut state = self.state();
        match self.dispatch(&mut state, request) {
            Ok(reply) => reply,
            Err(error) => response::Body::Error(error),
        }
    }

    /// Runs a relay request: pairing over the link the client relays.
    pub(crate) fn relay(&self, request: &request::Body, relay: RelayEnd) -> response::Body {
        let outcome = match request {
            request::Body::PairAdmit(_) => self.pair_admit(relay),
            request::Body::PairJoin(join) => self.pair_join(join, relay),
            request::Body::PairReceiveKeys(receive) => self.pair_receive_keys(receive, relay),
            _ => Err(bad_request("not a relay request")),
        };
        outcome.unwrap_or_else(response::Body::Error)
    }

    /// Whether `domain` is unlocked in this process.
    pub(crate) fn unlocked(&self, domain: DomainId) -> bool {
        self.state()
            .vault
            .as_mut()
            .is_some_and(|vault| vault.is_unlocked(domain))
    }

    /// Fails unless `device_id` names a device of the vault that can be
    /// revoked. Needs no key.
    pub(crate) fn check_revocable(
        &self,
        device_id: &[u8],
        even_without_keys: bool,
    ) -> Result<(), proto::Error> {
        let id = convert::device_id(device_id)?;
        let mut state = self.state();
        Self::revocable(self.vault(&mut state)?, id, even_without_keys)
    }

    /// Whether the vault has a recovery kit. Needs no key.
    pub(crate) fn has_recovery_kit(&self) -> Result<bool, proto::Error> {
        let mut state = self.state();
        self.vault(&mut state)?
            .has_recovery_kit()
            .map_err(vault_error)
    }
}

/// Lower-case names of the domains, for the start-up message.
pub(crate) fn domain_names() -> String {
    DomainId::ALL.map(domain_name).join(", ")
}
