//! The update information of a release, `update.json`
//! (`docs/spec/update.md` §5.1).

use serde::Deserialize;

/// The largest `update.json` that is read.
pub(crate) const MAX_INFO: usize = 16 * 1024;
/// The largest setup that is downloaded.
pub(crate) const MAX_SETUP: u64 = 1 << 30;
/// The only format there is.
const FORMAT: u64 = 1;

/// What a release says about itself, once its signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdateInfo {
    /// Its version.
    pub(crate) version: semver::Version,
    /// The setup for Windows on x64: `ZeroPass-<version>-windows-x64-setup.exe`.
    pub(crate) file: String,
    /// The setup's size, in bytes.
    pub(crate) size: u64,
    /// The setup's SHA-256.
    pub(crate) sha256: [u8; 32],
}

#[derive(Deserialize)]
struct Raw {
    format: u64,
    version: String,
    #[serde(rename = "windows-x64")]
    windows_x64: RawSetup,
}

#[derive(Deserialize)]
struct RawSetup {
    file: String,
    size: u64,
    sha256: String,
}

/// Reads `update.json`. Fields it does not know are left alone.
pub(crate) fn parse(bytes: &[u8]) -> Result<UpdateInfo, String> {
    if bytes.len() > MAX_INFO {
        return Err(format!(
            "the update information is larger than {MAX_INFO} bytes"
        ));
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err("the update information starts with a byte order mark".to_owned());
    }
    let raw: Raw = serde_json::from_slice(bytes)
        .map_err(|e| format!("the update information is not valid: {e}"))?;
    if raw.format != FORMAT {
        return Err(format!(
            "the update information has format {}, which this version does not know",
            raw.format
        ));
    }
    let version = semver::Version::parse(&raw.version)
        .map_err(|e| format!("the update information names no valid version ({e})"))?;
    let setup = raw.windows_x64;
    if setup.file != format!("ZeroPass-{}-windows-x64-setup.exe", raw.version) {
        return Err(format!(
            "the update information names an unexpected setup: {}",
            setup.file
        ));
    }
    if setup.size == 0 || setup.size > MAX_SETUP {
        return Err(format!(
            "the update information gives the setup an unlikely size: {}",
            setup.size
        ));
    }
    let sha256 = parse_sha256(&setup.sha256)
        .ok_or("the update information gives no valid SHA-256 for the setup")?;
    Ok(UpdateInfo {
        version,
        file: setup.file,
        size: setup.size,
        sha256,
    })
}

/// 64 lowercase hexadecimal digits.
fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let mut hash = [0u8; 32];
    for (byte, pair) in hash.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
    }
    Some(hash)
}

fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// Lowercase hexadecimal.
#[cfg(any(windows, test))]
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn json(version: &str, file: &str, size: u64, sha256: &str) -> String {
        format!(
            r#"{{"format": 1, "version": "{version}", "windows-x64": {{"file": "{file}", "size": {size}, "sha256": "{sha256}"}}}}"#
        )
    }

    #[test]
    fn reads_the_information_of_a_release() {
        let info = parse(
            json(
                "0.1.0-beta.2",
                "ZeroPass-0.1.0-beta.2-windows-x64-setup.exe",
                10_485_760,
                SHA,
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            info.version,
            semver::Version::parse("0.1.0-beta.2").unwrap()
        );
        assert_eq!(info.file, "ZeroPass-0.1.0-beta.2-windows-x64-setup.exe");
        assert_eq!(info.size, 10_485_760);
        assert_eq!(hex(&info.sha256), SHA);
    }

    #[test]
    fn leaves_fields_it_does_not_know_alone() {
        let text = r#"{"format": 1, "version": "1.0.0", "notes": "x", "windows-x64": {"file": "ZeroPass-1.0.0-windows-x64-setup.exe", "size": 1, "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "arm": true}, "linux": {}}"#;
        assert!(parse(text.as_bytes()).is_ok());
    }

    #[test]
    fn refuses_what_is_not_as_specified() {
        let file = "ZeroPass-1.0.0-windows-x64-setup.exe";
        for bad in [
            json("1.0.0", file, 1, SHA).replace("\"format\": 1", "\"format\": 2"),
            json("v1.0.0", "ZeroPass-v1.0.0-windows-x64-setup.exe", 1, SHA),
            json("1.0", "ZeroPass-1.0-windows-x64-setup.exe", 1, SHA),
            json("1.0.0", "ZeroPass-1.0.1-windows-x64-setup.exe", 1, SHA),
            json("1.0.0", "../ZeroPass-1.0.0-windows-x64-setup.exe", 1, SHA),
            json("1.0.0", file, 0, SHA),
            json("1.0.0", file, MAX_SETUP + 1, SHA),
            json("1.0.0", file, 1, &SHA.to_uppercase()),
            json("1.0.0", file, 1, &SHA[..63]),
            json("1.0.0", file, 1, &format!("{}g", &SHA[..63])),
            r#"{"format": 1, "version": "1.0.0"}"#.to_owned(),
            "not json".to_owned(),
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let mut with_bom = vec![0xef, 0xbb, 0xbf];
        with_bom.extend_from_slice(json("1.0.0", file, 1, SHA).as_bytes());
        assert!(parse(&with_bom).is_err());
        let large = format!("{}{}", json("1.0.0", file, 1, SHA), " ".repeat(MAX_INFO));
        assert!(parse(large.as_bytes()).is_err());
    }

    #[test]
    fn writes_hexadecimal() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }
}
