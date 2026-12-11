//! HTTPS requests to github.com with the operating system's HTTP client,
//! WinHTTP (`docs/spec/update.md` §6.2): HTTPS only; redirects followed, but
//! never from HTTPS to HTTP; the system's proxy settings; no cookies and no
//! credentials; a user agent that names the installed version; time limits;
//! and a limit on how much is read.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use windows::Win32::Networking::WinHttp::{
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
    WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH, WINHTTP_DISABLE_COOKIES, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_OPTION_DISABLE_FEATURE,
    WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
};
use windows::core::{HSTRING, PCWSTR};

/// The only server asked.
const HOST: &str = "github.com";
/// Time limits, in milliseconds: finding the server's address, connecting,
/// sending the request, and each wait for data.
const RESOLVE_MS: i32 = 15_000;
const CONNECT_MS: i32 = 15_000;
const SEND_MS: i32 = 30_000;
const RECEIVE_MS: i32 = 30_000;
/// How much is read at a time.
const CHUNK: usize = 64 * 1024;

/// A WinHTTP handle, closed when it is dropped.
struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void, what: &str) -> Result<Handle, String> {
        if raw.is_null() {
            Err(failure(what, &windows::core::Error::from_thread()))
        } else {
            Ok(Handle(raw))
        }
    }

    fn set(&self, option: u32, value: u32) -> Result<(), String> {
        // SAFETY: a valid handle; the value is a 32-bit word, as these
        // options take.
        unsafe {
            WinHttpSetOption(
                Some(self.0.cast_const()),
                option,
                Some(&value.to_ne_bytes()),
            )
        }
        .map_err(|e| failure("cannot set up the request", &e))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is valid and closed once; WinHTTP closes the
        // handles opened from it first.
        let _ = unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// Asks github.com for `path` with GET. Returns the status code. If it is
/// 200, passes the body to `sink` piece by piece, and fails if it is longer
/// than `limit` bytes.
pub(crate) fn get(
    path: &str,
    limit: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u16, String> {
    let agent = HSTRING::from(format!("ZeroPass-update/{}", env!("CARGO_PKG_VERSION")));
    // SAFETY: valid strings; the system's proxy settings (no proxy named).
    let session = Handle::new(
        unsafe {
            WinHttpOpen(
                &agent,
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        },
        "cannot start WinHTTP",
    )?;
    // SAFETY: a valid handle.
    unsafe { WinHttpSetTimeouts(session.0, RESOLVE_MS, CONNECT_MS, SEND_MS, RECEIVE_MS) }
        .map_err(|e| failure("cannot set up the request", &e))?;
    session.set(
        WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP,
    )?;
    // SAFETY: a valid handle and string.
    let connection = Handle::new(
        unsafe {
            WinHttpConnect(
                session.0,
                &HSTRING::from(HOST),
                INTERNET_DEFAULT_HTTPS_PORT,
                0,
            )
        },
        "cannot reach GitHub",
    )?;
    // SAFETY: a valid handle and strings; HTTP/1.1, no referrer, any type.
    let request = Handle::new(
        unsafe {
            WinHttpOpenRequest(
                connection.0,
                &HSTRING::from("GET"),
                &HSTRING::from(path),
                PCWSTR::null(),
                PCWSTR::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        },
        "cannot ask GitHub",
    )?;
    request.set(WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_DISABLE_COOKIES)?;
    request.set(
        WINHTTP_OPTION_AUTOLOGON_POLICY,
        WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
    )?;
    // SAFETY: a valid handle; no headers and no body.
    unsafe { WinHttpSendRequest(request.0, None, None, 0, 0, 0) }
        .map_err(|e| failure("cannot ask GitHub", &e))?;
    // SAFETY: a valid handle.
    unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) }
        .map_err(|e| failure("GitHub did not answer", &e))?;

    let mut status = 0u32;
    let mut size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: the buffer is the u32 that `size` describes.
    unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(ptr::from_mut(&mut status).cast()),
            &mut size,
            ptr::null_mut(),
        )
    }
    .map_err(|e| failure("GitHub's answer cannot be read", &e))?;
    let status = u16::try_from(status).unwrap_or(0);
    if status != 200 {
        return Ok(status);
    }

    let mut buffer = vec![0u8; CHUNK];
    let mut total: u64 = 0;
    loop {
        let mut read = 0u32;
        // SAFETY: the buffer is valid for its length, which the call is given.
        unsafe {
            WinHttpReadData(
                request.0,
                buffer.as_mut_ptr().cast(),
                u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                &mut read,
            )
        }
        .map_err(|e| failure("the download stopped", &e))?;
        if read == 0 {
            return Ok(status);
        }
        total = total.saturating_add(u64::from(read));
        if total > limit {
            return Err(format!("GitHub sent more than the {limit} bytes expected"));
        }
        sink(&buffer[..usize::try_from(read).unwrap_or(0)])?;
    }
}

/// A failure, in words: WinHTTP's own errors have no text of their own in
/// the system.
fn failure(what: &str, error: &windows::core::Error) -> String {
    let code = error.code().0 as u32;
    let win32 = if code & 0xffff_0000 == 0x8007_0000 {
        code & 0xffff
    } else {
        code
    };
    let reason = match win32 {
        12002 => "the connection timed out".to_owned(),
        12007 => "the name github.com could not be resolved (is this computer offline?)".to_owned(),
        12029 => "the connection could not be made (is this computer offline?)".to_owned(),
        12030 | 12031 => "the connection was closed".to_owned(),
        12038 | 12037 | 12044 | 12045 | 12169 | 12175 | 12157 => {
            "the secure connection failed: the server's certificate or the connection was not trusted".to_owned()
        }
        12156 => "a redirect was refused".to_owned(),
        12180 | 12166 | 12167 | 12178 => "the proxy settings could not be used".to_owned(),
        _ => match error.message() {
            message if message.trim().is_empty() => format!("error {win32}"),
            message => format!("{} (error {win32})", message.trim_end_matches(['.', '\r', '\n'])),
        },
    };
    format!("{what}: {reason}")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn fetch(path: &str, limit: u64) -> Result<(u16, Vec<u8>), String> {
        let mut body = Vec::new();
        let status = get(path, limit, &mut |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok((status, body))
    }

    /// Asks github.com from a process hardened as zp-update hardens itself
    /// (no dynamic code, system libraries only): `cargo test -p zp-update --
    /// --ignored`. Needs the network; CI does not run it.
    #[test]
    #[ignore = "needs the network"]
    fn asks_github_from_a_hardened_process() {
        let hardening = zp_sandbox::harden_network_process();
        assert!(hardening.failed().is_empty(), "{:?}", hardening.failed());
        // The update information of the latest release: an answer either
        // way, 404 while no release is published.
        let (status, _) = fetch(
            "/makomo-oss/ZeroPass/releases/latest/download/update.json",
            16 * 1024,
        )
        .unwrap();
        assert!(status == 200 || status == 404, "{status}");
        // A redirect to another host (the picture of the project's owner).
        let (status, body) = fetch("/makomo-oss.png", 1 << 20).unwrap();
        assert_eq!(status, 200);
        assert!(body.starts_with(b"\x89PNG"), "not a picture");
        // More than the limit.
        let error = fetch("/makomo-oss.png", 16).unwrap_err();
        assert!(error.contains("more than the 16 bytes"), "{error}");
    }
}
