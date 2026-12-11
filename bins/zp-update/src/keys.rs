//! The public key that signs the update information of releases
//! (`docs/spec/update.md` §7).
//!
//! The owner of the project made the key on 2026-12-11 with `minisign -G -E`
//! (Ed25519: minisign 2 makes SLH-DSA keys unless told otherwise, which
//! zp-update does not accept) and keeps its secret half on their own computer;
//! its public half is here, as the base64 line of `minisign.pub` (key ID
//! 6986E5707040B376), and in the README. Without a key, zp-update says that it
//! cannot check for updates (`no-key`) and never offers one.

/// The base64 line of `minisign.pub`, or `None` while there is no key.
pub(crate) const PUBLIC_KEY: Option<&str> =
    Some("RWR2s0BwcOWGab2Q/MgJlrvdRTsyGVu5uQiMi5R9rv0ztLVsi63Rq2t+");

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use crate::minisign::PublicKey;

    #[test]
    fn the_key_is_a_minisign_ed25519_public_key() {
        PublicKey::parse(super::PUBLIC_KEY.unwrap()).unwrap();
    }
}
