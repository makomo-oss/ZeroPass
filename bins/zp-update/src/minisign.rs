//! Checks minisign signatures (`docs/spec/update.md` §5.2).
//!
//! Only the current form is accepted: `ED`, an Ed25519 signature of the
//! BLAKE2b-512 hash of the file by the key it names, followed by a second
//! signature, over the first and the trusted comment. The legacy form (`Ed`,
//! the file itself signed) is refused.
//!
//! A signature file is four lines:
//!
//! ```text
//! untrusted comment: <anything>
//! base64(ED || key id (8 bytes) || signature (64 bytes))
//! trusted comment: <text>
//! base64(signature of the signature above and the text)
//! ```

use base64ct::{Base64, Encoding};
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, VerifyingKey};

/// The longest signature file that is read.
pub(crate) const MAX_SIGNATURE: usize = 4096;

/// The algorithm of a public key.
const KEY_ALGORITHM: &[u8; 2] = b"Ed";
/// The algorithm of a signature of the file's hash.
const PREHASHED: &[u8; 2] = b"ED";
/// The legacy algorithm: the file itself signed.
const LEGACY: &[u8; 2] = b"Ed";
const UNTRUSTED: &str = "untrusted comment: ";
const TRUSTED: &str = "trusted comment: ";

/// A minisign public key.
#[derive(Debug, Clone)]
pub(crate) struct PublicKey {
    id: [u8; 8],
    key: VerifyingKey,
}

impl PublicKey {
    /// Reads a public key as `minisign -G` writes it: the base64 line, alone
    /// or after its untrusted comment.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let line = text
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .ok_or("the public key is empty")?;
        let mut bytes = [0u8; 42];
        let decoded =
            Base64::decode(line, &mut bytes).map_err(|_| "the public key is not a minisign key")?;
        if decoded.len() != bytes.len() || &bytes[..2] != KEY_ALGORITHM {
            return Err("the public key is not a minisign key".to_owned());
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&bytes[2..10]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[10..]);
        let key = VerifyingKey::from_bytes(&key)
            .map_err(|_| "the public key is not a valid Ed25519 key")?;
        Ok(PublicKey { id, key })
    }
}

/// Checks a signature of `message` by `key`. Returns the trusted comment.
pub(crate) fn verify(key: &PublicKey, message: &[u8], signature: &str) -> Result<String, String> {
    if signature.len() > MAX_SIGNATURE {
        return Err(format!(
            "the signature is larger than {MAX_SIGNATURE} bytes"
        ));
    }
    let mut lines = signature.lines();
    let mut next = || lines.next().ok_or("the signature is cut short");
    if !next()?.starts_with(UNTRUSTED) {
        return Err("the signature does not start with its untrusted comment".to_owned());
    }
    let mut signed = [0u8; 74];
    let decoded = Base64::decode(next()?.trim_end(), &mut signed)
        .map_err(|_| "the signature is not base64")?;
    if decoded.len() != signed.len() {
        return Err("the signature has the wrong length".to_owned());
    }
    let trusted = next()?
        .strip_prefix(TRUSTED)
        .ok_or("the signature has no trusted comment")?
        .to_owned();
    let mut global = [0u8; 64];
    let decoded = Base64::decode(next()?.trim_end(), &mut global)
        .map_err(|_| "the signature is not base64")?;
    if decoded.len() != global.len() {
        return Err("the signature of the trusted comment has the wrong length".to_owned());
    }
    if lines.any(|line| !line.trim().is_empty()) {
        return Err("something follows the signature".to_owned());
    }

    let (algorithm, rest) = signed.split_at(2);
    let (id, signature_bytes) = rest.split_at(8);
    if algorithm == LEGACY {
        return Err("the signature has the legacy form, which is not accepted".to_owned());
    }
    if algorithm != PREHASHED {
        return Err("the signature is not a minisign signature".to_owned());
    }
    if id != key.id {
        return Err("the signature was made with another key".to_owned());
    }
    let mut first = [0u8; 64];
    first.copy_from_slice(signature_bytes);
    let hash = Blake2b512::digest(message);
    key.key
        .verify_strict(&hash, &Signature::from_bytes(&first))
        .map_err(|_| "the signature does not match the file".to_owned())?;
    let mut covered = first.to_vec();
    covered.extend_from_slice(trusted.as_bytes());
    key.key
        .verify_strict(&covered, &Signature::from_bytes(&global))
        .map_err(|_| "the signature of the trusted comment does not match".to_owned())?;
    Ok(trusted)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    // Made with the reference implementation (the `minisign` crate, 0.7):
    // a throwaway key, and its signature of MESSAGE.
    const PUBLIC_KEY: &str = "untrusted comment: minisign public key: 59351A3C04D5D967\n\
                              RWRn2dUEPBo1Waufv3sc2/OUUdtLqCA+fRKS/qfGVXzhBYzUHQup5Smx\n";
    const SIGNATURE: &str = "untrusted comment: signature from minisign secret key\n\
        RURn2dUEPBo1WUDEgpfnJ2mMSm642HZwM7292+KYbAN9kcYAGmVmJc7RZPSe5JsZTfd11XCoB/V9X+L4KtXeh+MXu9qQTRXPiA0=\n\
        trusted comment: ZeroPass 0.1.0-beta.2\n\
        PaFJ6Vdrwe18l3g7pTyKJ89iFQpeNoYitNI48z1LGcYXZJBKBNHklYVBuY+fk3zmV9s3I6TM1QqqpvUNZD2MCQ==\n";
    const MESSAGE: &str = "{\n  \"format\": 1,\n  \"version\": \"0.1.0-beta.2\",\n  \"windows-x64\": {\n    \
        \"file\": \"ZeroPass-0.1.0-beta.2-windows-x64-setup.exe\",\n    \"size\": 10485760,\n    \
        \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n  }\n}\n";

    fn reference_key() -> PublicKey {
        PublicKey::parse(PUBLIC_KEY).unwrap()
    }

    fn base64(bytes: &[u8]) -> String {
        let mut buffer = vec![0u8; Base64::encoded_len(bytes)];
        Base64::encode(bytes, &mut buffer).unwrap().to_owned()
    }

    /// A signature made here, in the same form, with the given algorithm.
    fn sign(
        signing: &SigningKey,
        id: [u8; 8],
        algorithm: &[u8; 2],
        message: &[u8],
        trusted: &str,
    ) -> String {
        let first = if algorithm == PREHASHED {
            signing.sign(&Blake2b512::digest(message))
        } else {
            signing.sign(message)
        };
        let mut line = algorithm.to_vec();
        line.extend_from_slice(&id);
        line.extend_from_slice(&first.to_bytes());
        let mut covered = first.to_bytes().to_vec();
        covered.extend_from_slice(trusted.as_bytes());
        let global = signing.sign(&covered);
        format!(
            "untrusted comment: test\n{}\ntrusted comment: {trusted}\n{}\n",
            base64(&line),
            base64(&global.to_bytes())
        )
    }

    fn own_key(signing: &SigningKey, id: [u8; 8]) -> PublicKey {
        let mut bytes = KEY_ALGORITHM.to_vec();
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(signing.verifying_key().as_bytes());
        PublicKey::parse(&base64(&bytes)).unwrap()
    }

    #[test]
    fn accepts_a_signature_of_the_reference_implementation() {
        let trusted = verify(&reference_key(), MESSAGE.as_bytes(), SIGNATURE).unwrap();
        assert_eq!(trusted, "ZeroPass 0.1.0-beta.2");
        // The key alone, without its comment, and Windows line ends.
        let key =
            PublicKey::parse("RWRn2dUEPBo1Waufv3sc2/OUUdtLqCA+fRKS/qfGVXzhBYzUHQup5Smx").unwrap();
        assert!(verify(&key, MESSAGE.as_bytes(), &SIGNATURE.replace('\n', "\r\n")).is_ok());
    }

    #[test]
    fn refuses_a_changed_file_or_comment() {
        let changed = MESSAGE.replace("10485760", "10485761");
        assert!(
            verify(&reference_key(), changed.as_bytes(), SIGNATURE)
                .unwrap_err()
                .contains("does not match the file")
        );
        let comment = SIGNATURE.replace("ZeroPass 0.1.0-beta.2", "ZeroPass 9.9.9");
        assert!(
            verify(&reference_key(), MESSAGE.as_bytes(), &comment)
                .unwrap_err()
                .contains("trusted comment")
        );
    }

    #[test]
    fn refuses_another_key() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let signature = sign(
            &signing,
            [1; 8],
            PREHASHED,
            MESSAGE.as_bytes(),
            "ZeroPass 0.1.0-beta.2",
        );
        // Its own key accepts it; the reference key does not.
        assert!(verify(&own_key(&signing, [1; 8]), MESSAGE.as_bytes(), &signature).is_ok());
        assert!(
            verify(&reference_key(), MESSAGE.as_bytes(), &signature)
                .unwrap_err()
                .contains("another key")
        );
        // Another key that claims the reference key's identifier.
        let reference_id = {
            let mut bytes = [0u8; 42];
            Base64::decode(
                "RWRn2dUEPBo1Waufv3sc2/OUUdtLqCA+fRKS/qfGVXzhBYzUHQup5Smx",
                &mut bytes,
            )
            .unwrap();
            let mut id = [0u8; 8];
            id.copy_from_slice(&bytes[2..10]);
            id
        };
        let forged = sign(
            &signing,
            reference_id,
            PREHASHED,
            MESSAGE.as_bytes(),
            "ZeroPass 0.1.0-beta.2",
        );
        assert!(
            verify(&reference_key(), MESSAGE.as_bytes(), &forged)
                .unwrap_err()
                .contains("does not match the file")
        );
    }

    #[test]
    fn refuses_the_legacy_form() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let key = own_key(&signing, [2; 8]);
        let legacy = sign(
            &signing,
            [2; 8],
            LEGACY,
            MESSAGE.as_bytes(),
            "ZeroPass 0.1.0-beta.2",
        );
        assert!(
            verify(&key, MESSAGE.as_bytes(), &legacy)
                .unwrap_err()
                .contains("legacy")
        );
        let unknown = sign(
            &signing,
            [2; 8],
            b"XX",
            MESSAGE.as_bytes(),
            "ZeroPass 0.1.0-beta.2",
        );
        assert!(verify(&key, MESSAGE.as_bytes(), &unknown).is_err());
    }

    #[test]
    fn refuses_what_is_not_a_signature() {
        let key = reference_key();
        let message = MESSAGE.as_bytes();
        let lines: Vec<&str> = SIGNATURE.lines().collect();
        for bad in [
            String::new(),
            lines[..3].join("\n"),
            format!("comment: x\n{}", lines[1..].join("\n")),
            format!("{}\n{}\ncomment: x\n{}", lines[0], lines[1], lines[3]),
            format!("{}\nnot base64!\n{}\n{}", lines[0], lines[2], lines[3]),
            format!(
                "{}\n{}\n{}\n{}",
                lines[0],
                &lines[1][..20],
                lines[2],
                lines[3]
            ),
            format!(
                "{}\n{}\n{}\n{}",
                lines[0],
                lines[1],
                lines[2],
                &lines[3][..20]
            ),
            format!("{SIGNATURE}one more line\n"),
            format!("{SIGNATURE}{}", " ".repeat(MAX_SIGNATURE)),
        ] {
            assert!(verify(&key, message, &bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn refuses_what_is_not_a_public_key() {
        for bad in [
            "",
            "untrusted comment: nothing else\n",
            "not base64!",
            // A signature line, not a key.
            "RURn2dUEPBo1WUDEgpfnJ2mMSm642HZwM7292+KYbAN9kcYAGmVmJc7RZPSe5JsZTfd11XCoB/V9X+L4KtXeh+MXu9qQTRXPiA0=",
            // The key's bytes under another algorithm.
            "RURn2dUEPBo1Waufv3sc2/OUUdtLqCA+fRKS/qfGVXzhBYzUHQup5Smx",
        ] {
            assert!(PublicKey::parse(bad).is_err(), "{bad:?}");
        }
    }
}
