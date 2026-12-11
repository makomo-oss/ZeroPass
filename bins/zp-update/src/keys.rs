//! The public key that signs the update information of releases
//! (`docs/spec/update.md` §7).
//!
//! The owner of the project made the key with `minisign -G` and keeps its
//! secret half on their own computer; its public half goes here, as the base64
//! line of `minisign.pub`, and in the README. Until it is here, zp-update
//! says that it cannot check for updates (`no-key`) and never offers one.

/// The base64 line of `minisign.pub`, or `None` while there is no key.
pub(crate) const PUBLIC_KEY: Option<&str> = None;
